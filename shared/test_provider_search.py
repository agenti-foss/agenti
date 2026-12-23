#!/usr/bin/env python3
"""test_provider_search.py — web search through the run's own AI provider
(provider_search.py): what is asked, what is read back, what it costs and how it
fails. The answers are shaped like the providers' documentation; no network."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import model_registry as mr  # noqa: E402
import provider_http  # noqa: E402
import provider_search as ps  # noqa: E402

FAILS = []


def check(name, got, want=True):
    ok = got == want
    print(("  [ OK ] " if ok else "  [FAIL] ") + name + ("" if ok else f"\n         got  {got!r}\n         want {want!r}"))
    if not ok:
        FAILS.append(name)


SENT = []
ENV = {"AGENTI_RELAY": "http://127.0.0.1:8429", "ANTHROPIC_API_KEY": "ant-key", "OPENAI_API_KEY": "oai-key"}


def search(model, answer, env=ENV, **kw):
    def post(url, body, headers, relay, timeout):
        SENT.append((url, body, headers, relay))
        if isinstance(answer, Exception):
            raise answer
        return answer
    return ps.Search(model, env=env, post=post)("acme leaks", **kw)


print("=== Claude ===")
CLAUDE = {"stop_reason": "end_turn", "usage": {"input_tokens": 6039, "output_tokens": 931, "server_tool_use": {"web_search_requests": 1}}, "content": [
    {"type": "thinking", "thinking": ""},
    {"type": "server_tool_use", "id": "s1", "name": "web_search", "input": {"query": "acme leaks"}},
    {"type": "web_search_tool_result", "tool_use_id": "s1", "content": [
        {"type": "web_search_result", "url": "https://a.example/1", "title": "One", "encrypted_content": "x", "page_age": "April 30, 2025"},
        {"type": "web_search_result", "url": "https://b.example/2", "title": "Two", "encrypted_content": "y"},
        {"type": "web_search_result", "url": "javascript:alert(1)", "title": "Bad"}]},
    {"type": "text", "text": "One says so.", "citations": [{"type": "web_search_result_location", "url": "https://a.example/1", "title": "One", "cited_text": "Acme leaked a file."}]}]}
f = search("claude-sonnet-5-5", CLAUDE, only=["*.example.com", "Example.com."])
url, body, headers, relay = SENT[-1]
check("one request to the provider, through the relay, with the run's own key", (url, headers["x-api-key"], relay), ("https://api.anthropic.com/v1/messages", "ant-key", "http://127.0.0.1:8429"))
check("the only tool is one search, in the allowed domains", body["tools"], [{"type": "web_search_20250305", "name": "web_search", "max_uses": 1, "allowed_domains": ["example.com"]}])
check("little effort, where the model takes a level", (body.get("output_config"), "output_config" in (search("claude-haiku-4-5", CLAUDE), SENT[-1][1])[1]), ({"effort": "low"}, False))
check("the pages, with what the provider quotes; only web addresses", f.results,
      [{"title": "One", "url": "https://a.example/1", "description": "Acme leaked a file."}, {"title": "Two", "url": "https://b.example/2", "description": ""}])
p = mr.price_for("claude-sonnet-5-5", {})
check("the cost: the search and what it read", round(f.usd, 6), round(0.01 + 6039 * p.input / 1e6 + 931 * p.output / 1e6, 6))
search("claude-sonnet-5-5", CLAUDE, without=["payroll.example.com"])
check("exclusions are left out by the provider", SENT[-1][1]["tools"][0].get("blocked_domains"), ["payroll.example.com"])


def claude(content, **more):
    return search("claude-sonnet-5-5", {"content": content, "usage": {"input_tokens": 10, "output_tokens": 1}, **more})


err = [{"type": "web_search_tool_result", "content": {"type": "web_search_tool_result_error", "error_code": "too_many_requests"}}]
check("a search error is said in words, and only tokens are charged", ("try again in a minute" in claude(err).problem, claude(err).usd < 0.001), (True, True))
check("a second search it was not allowed doesn't spoil the first",
      (lambda r: (r.problem, len(r.results)))(claude(CLAUDE["content"] + [{"type": "web_search_tool_result", "content": {"error_code": "max_uses_exceeded"}}])), ("", 2))
check("no matches is not a problem", (lambda r: (r.problem, r.results))(claude([{"type": "web_search_tool_result", "content": []}])), ("", []))
check("no search at all is", "without searching" in claude([{"type": "text", "text": "I think..."}]).problem)
check("a declined search says so", "declined" in claude([], stop_reason="refusal").problem)

print("\n=== ChatGPT ===")
text = "- One says so ([a.example](https://a.example/1?utm_source=openai))\n- Two is about Acme ([b](https://b.example/2))"
i, j = text.index("("), text.index("([b]")
OPENAI = {"status": "completed", "usage": {"input_tokens": 9000, "output_tokens": 300, "input_tokens_details": {"cached_tokens": 0}}, "output": [
    {"type": "reasoning"},
    {"type": "web_search_call", "id": "ws", "status": "completed", "action": {"type": "search", "queries": ["acme leaks 2026"], "sources": [
        {"type": "url", "url": "https://a.example/1"}, {"type": "url", "url": "https://c.example/3"}]}},
    {"type": "message", "content": [{"type": "output_text", "text": text, "annotations": [
        {"type": "url_citation", "start_index": i, "end_index": i + 40, "url": "https://a.example/1?utm_source=openai", "title": "One"},
        {"type": "url_citation", "start_index": j, "end_index": len(text), "url": "https://b.example/2", "title": "Two"}]}]}]}
f = search("openai:gpt-6.2-sol", OPENAI, without=["payroll.example.com"])
url, body, headers, relay = SENT[-1]
check("one request to the provider, with the run's own key", (url, headers["Authorization"]), ("https://api.openai.com/v1/responses", "Bearer oai-key"))
check("one search from its index: no live page is opened", (body["tools"], body["max_tool_calls"], body["store"]),
      ([{"type": "web_search", "external_web_access": False, "filters": {"blocked_domains": ["payroll.example.com"]}}], 1, False))
check("cited pages first, then the other sources; each once, its tracking mark gone", f.results, [
    {"title": "One", "url": "https://a.example/1", "description": "One says so"}, {"title": "Two", "url": "https://b.example/2", "description": "Two is about Acme"},
    {"title": "c.example", "url": "https://c.example/3", "description": ""}])
check("what it really searched for is kept", f.searched, ["acme leaks 2026"])
p = mr.price_for("openai:gpt-6.2-sol", {})
check("the cost", round(f.usd, 6), round(0.01 + 9000 * p.input / 1e6 + 300 * p.output / 1e6, 6))

print("\n=== when it cannot ===")
n = len(SENT)
check("no relay, no request", ("relay" in search("openai:gpt-6.2-sol", OPENAI, env={**ENV, "AGENTI_RELAY": ""}).problem, len(SENT)), (True, n))
check("a self-hosted model has none", "self-hosted" in ps.Search("local:qwen3:32b", env=ENV).unavailable)
check("cloud models have", [ps.Search(m, env=ENV).unavailable for m in ("claude-opus-5-6", "openai:gpt-6.2-sol")], ["", ""])
no = provider_http.ProviderRefused
check("switched off in the account: said so", "switched off" in search("claude-sonnet-5-5", no(400, "invalid_request_error", "Web search is not enabled for this organization")).problem)
check("no credit: the usual words", "no credit" in search("openai:gpt-6.2-sol", no(429, "insufficient_quota", "You exceeded your current quota")).problem)
check("the key never shows in a problem", "sk-abc" in search("openai:gpt-6.2-sol", no(400, "x", "bad key sk-abcdefghijklmnop1234")).problem, False)
check("a dropped connection is a problem, not a crash", "ConnectionResetError" in search("openai:gpt-6.2-sol", ConnectionResetError("reset")).problem)
check("an odd answer is a problem, not a crash", [bool(search(m, {}).problem) for m in ("claude-sonnet-5-5", "openai:gpt-6.2-sol")], [True, True])

print()
if FAILS:
    sys.exit(f"FAILED: {len(FAILS)}: " + "; ".join(FAILS))
print("all passed")
