# Finding help

*For everyone who uses Agenti.*

## The short version

In Agenti, open the menu at the top right and choose **Docs**. Every help page is listed
with a one-line summary. Type in the search bar to find the page, and the
section, that mentions what you are looking for.

## Searching

- Results appear as you type, from the second letter.
- A section matches only when it contains **every** word you typed. Add a word
  to narrow the results; remove one to widen them.
- Part of a word is enough: `pass` finds both *password* and *passkey*.
- Opening a result takes you straight to that section with your words
  highlighted. **Clear** removes the highlighting.
- Reading a page? Click in the search bar and choose **This page** or
  **All docs**. **This page** highlights every match in the text you are
  reading, says which one you are on ("3 of 12 matches", or "No matches on this
  page"), and **Enter** (or the arrows beside the count) steps to the next one;
  **Shift+Enter** goes back. **All docs** lists the matching sections in a
  small scrollable window under the bar, the same results as on the main Docs
  page. Your choice is remembered.
- On the Docs page, press `/` to jump to the search bar, **Enter** to open the
  first result (or step to the next match), the arrow keys to move between
  results, and **Esc** to clear the search.
- Scrolled down a long page? The search bar moves into the top bar and works
  right there, with the same choice and the same results, without taking you
  back to the top. On a phone the search is the round magnifier button, which
  takes you up to the search bar; clearing the search takes you back to where
  you were reading.

## From the command line

The same pages and the same search work on the Agenti host. No root is needed.

- `agenti docs` lists every page, with its summary.
- `agenti docs signing-in` prints one page (a picture becomes a line that says what it shows).
- `agenti docs search passkey` searches every page.

Add `--json` to any of them for output a script can read.
