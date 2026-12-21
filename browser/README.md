# UAB Browser C++ Code (`browser/`)

Milestone **M5** custom C++ browser extensions live here:

- `uab.private.*` extension APIs (silent tab capture, isolated agent tabs, omnibox hooks, pref get/set)
- Native side panel & toolbar integration hooks
- Component extension loader registration

Keep this directory thin; browser automation and UI logic stay in `../extension/` and `../daemon/` so everything continues running in stock Chrome.
