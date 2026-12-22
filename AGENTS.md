# Bridge UI Copy & Design Rules

These rules apply to all user-facing UI surfaces in Bridge (`daemon/ui/`, `apps/shell/ui/`, `web/`, `extension/`).

## Test every string

1. Cover it. Can the user still do the task and predict what happens next? Then delete it.
2. Does something else on the screen already say it? Keep the better one.
3. Is it needed only the first time, or only when something goes wrong? Show it only then.

If you can't decide, delete it and note it in your report.

## Delete on sight

- Subtitles and section intros that restate the heading
- Descriptions under self-explanatory rows, cards or toggles
- Helper text that repeats the field label
- Instructions for using the interface ("Tap a card to see details")
- Greetings, encouragement, taglines and small labels above headings
- Sentences that count or narrate what is already visible
- Success messages for changes the user can see happen
- Text about the design itself ("Clean, distraction-free view"). Explain design choices in PRs/reports, never in the UI.

## Replace it with design

| The text was there to... | Do this instead |
|---|---|
| Say what the screen is | A specific title, or lead with the real content |
| Say what a button does | Name the button with a verb and its object: "Send invoice" |
| Explain an input format | The right keyboard, a picker, automatic formatting, or a filled-in default |
| Explain a setting | Show its current value, or preview the result |
| Describe a status | A number, date, progress bar or position |
| Separate or introduce sections | Spacing, grouping and order |
| Point to the next step | One clear primary action, placed where the eye ends up |
| Fill an empty screen | One short line and one button |

## Never remove

- What will be lost, charged, sent or shared, before the user commits
- Errors: what happened and how to fix it
- Why a permission is needed
- Legal, safety, medical and pricing information
- Accessibility labels. When visible text goes, screen reader users still need its meaning.
- A visible label on every input. A placeholder is not a label.

## Don't swap one kind of clutter for another

- No unlabeled icons unless they are universal (back, close, search, share)
- No text moved into tooltips or "i" buttons to get it off the screen
- No illustrations, gradients, badges, emoji or extra cards to fill the space
- Don't leave the old layout with holes in it. Rebalance size, spacing and order after removing text.
- Don't hide a useful action to look minimal

## Limits

Going over one of these needs a reason in the report/PR.

- Subtitle under a screen title: none
- Button: 1 to 3 words
- Helper text: one line, only when the input can't explain itself
- Empty state: one sentence and one action
- Confirmation dialog: the consequence in one sentence, with buttons that name the action, not "OK"
- One primary action per screen
- Three text sizes per screen, not counting accessibility scaling
