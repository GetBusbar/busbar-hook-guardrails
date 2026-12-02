# Keyword starter list

`ldnoobw_en.txt` is the English list from "List of Dirty, Naughty, Obscene, and Otherwise Bad Words"
(LDNOOBW), maintained by Shutterstock.

- Source: https://github.com/LDNOOBW/List-of-Dirty-Naughty-Obscene-and-Otherwise-Bad-Words (file `en`,
  commit `5faf2ba42d7b1c0977169ec3611df25a3c08eb13`), copied unmodified.
- Licence: Creative Commons Attribution 4.0 International (CC-BY-4.0),
  https://creativecommons.org/licenses/by/4.0/. Attribution: Shutterstock, Inc. and the LDNOOBW contributors.
  Add this attribution to NOTICE (GUARDRAILS §9 W0h).
- Use: bundled into `content.keywords` and enabled only when `params."content.keywords".starter` is `true`.
  The list is subjective and coarse (it was built to keep suggestions clean, not to judge intent), so the
  guardrail's default action for it is `log`.
- The list contains material many will find offensive.
