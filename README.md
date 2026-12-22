# Second Look

**Paste a text message you're not sure about. Second Look marks the exact words that are warning signs, tells you where any link really goes, and says what to do next.**

**Try it:** https://xun7w3ieoxqhwbu4snhyz6r7ee0xlkyr.lambda-url.us-east-1.on.aws/ (free demo; the first check after a quiet spell takes about 13 seconds to wake up)

[![CI](https://github.com/codeROCK-IZZY/scam-shield/actions/workflows/ci.yml/badge.svg)](https://github.com/codeROCK-IZZY/scam-shield/actions/workflows/ci.yml)

People in the US reported **$470 million** in losses to text scams in 2024, more than five times the 2020 number ([FTC Data Spotlight, April 2025](https://www.ftc.gov/news-events/data-visualizations/data-spotlight/2025/04/top-text-scams-2024)). The advice is always "don't click, check with the company directly". That only helps once someone already suspects the text. Second Look is for the moment before that: it says *why* a message looks wrong, in words a person can check for themselves.

![A fake toll text checked by Second Look: "Looks like a scam", with four warning signs highlighted in the message and explained](docs/result-desktop.png)

## What it does

- **Points to the words.** Every warning quotes the part of the message it came from and explains, in one sentence, why scammers write that ("Pay within 12 hours", "unpaid toll", "late fee").
- **Reads the link without opening it.** It shows the real website name behind the link and flags look-alikes: a link that says E-ZPass or USPS but isn't on their real domains, throwaway endings like `.top`, shorteners, bare IP addresses, and app downloads (`.apk`). It never visits a link.
- **Says what to do.** Don't tap, don't reply, check with the company using its real app or website (for 30+ commonly impersonated brands and agencies), forward to 7726, report to the FTC. If you already tapped or paid, it gives steps that fit what the message asked for: gift card, shared code, card details, Social Security number, crypto.
- **Never warns without a reason.** If it can't point to something in the message, the answer is "Low risk", with a reminder that this isn't a guarantee.

## How it works

```
message ──> links.py   find links (also "hxxps://", "example[.]com"), real domain, look-alike brand checks
        ──> flags.py   24 warning-sign rules, each tied to quoted words, from FTC / FBI / carrier guidance
        ──> model.py   text model trained on 3,591 labelled SMS (TF-IDF + logistic regression, run in plain Python)
        ──> detector   count the signs: strong = 2 points, medium = 1, weak (urgency) = 1 only next to another sign,
                       text model agreeing = 1 only next to another sign
                       3+ points "Looks like a scam" · 1-2 "Be careful" · 0 "Low risk"
        ──> agent.py   optional AI second opinion (LangGraph), then advice.py
```

The optional second opinion uses a free model (OpenRouter `:free` models or a local Ollama). It can only **add** caution, never remove it. Each sign it reports must quote words that are really in the message, or it is dropped. Phone numbers and email addresses are hidden before the message leaves the program. The public demo runs without it (no key is stored in the function).

## The main finding: a 0.996 AUC model that would have flagged a fifth of ordinary texts

The labelled data is the [SMS Phishing Dataset](https://data.mendeley.com/datasets/f45bkkt8pr/1) (Mishra and Soni, 5,971 messages, CC BY 4.0). Most of its messages are from the 2010s: UK prize texts, premium-rate numbers, and chat between friends. A text model trained on it looks excellent on its own held-out messages:

| Held-out test split (1,186 messages, run once) | Ordinary texts warned about | Scam (smishing) texts warned about | AUC |
|---|---|---|---|
| Text model alone | 4 / 967 (0.4%) | 124 / 125 (99.2%) | 0.996 |
| Second Look (signs, text model only as corroboration) | 9 / 967 (0.9%) | 104 / 125 (83.2%) | 0.994 |

But ordinary texts have changed. Today they are verification codes, pharmacy reminders, bank alerts and delivery updates, full of numbers, links and amounts. In the 2010s data, those features meant spam. Before writing any detection code, I wrote 40 ordinary modern texts. After the first run, I wrote 40 more and froze them as a holdout before changing anything:

| Ordinary modern texts | First text model (numbers and links as features) | Words-only text model alone | Second Look |
|---|---|---|---|
| Development set (40) | 31 warned, 24 called a scam | 16 (40%) | **0** |
| Holdout, run once (40) | – | 9 (22.5%) | **0** |

So the shipped design uses the text model only to decide *how serious* a message is that already has a quoted warning sign, never *whether* to warn. On the old benchmark that costs recall (99.2% → 83.2%); on today's ordinary texts it avoids flagging one in five. A model that only reports its benchmark score would have hidden this.

## Results on real scam texts published by US agencies

To test on scams people get now, a separate collector gathered messages that government agencies quote **word for word** (FBI IC3, FTC, IRS, FCC, USPIS, FDIC, NCUA, Social Security OIG, TreasuryDirect, and state attorneys general and DMVs). The 47 items, each with its source URL and page date, are in [data/agency_examples.json](data/agency_examples.json). Two quotes were spot-checked against their pages. The set was run once, after the rules were frozen.

| Agency set (run once) | Messages | Warned about | Called "scam" |
|---|---|---|---|
| Complete scam texts and emails | 19 | **11 (58%)** | 8 |
| Partial quotes (the page gave one sentence, e.g. "do you want to get a coffee?") | 10 | 6 (60%) | 0 |
| "Examples of false claims" listed by a regulator, not captured messages | 4 | 1 (25%) | 0 |
| Robocall transcripts (out of scope, shown for completeness) | 10 | 5 (50%) | 2 |
| Real TreasuryDirect emails | 4 | 3 warned | 3 |

The groups come from the collector's notes, written before scoring ([eval/agency_breakdown.py](eval/agency_breakdown.py)).

**This is the weak spot, stated plainly.** Second Look catches toll, parcel-fee, prize, code-theft, job and "wrong number" texts, but it missed these patterns:
- call-back lures with no link ("Disability Alert: Please call 253-xxx-xxxx regarding your recent disability benefits application")
- "Further action is required to accept this payment"
- student-loan "discharge" offers
- "we are having issues releasing your package"
- long fake-regulator emails

The three TreasuryDirect false alarms are real emails asking customers to validate their bank information. For those, Second Look's advice (go to the site yourself, don't use the link) is still the safe move. Improving these needs rules for the missed patterns *and* a fresh set of agency scams to measure them on, because this set has now been seen. With only 4 legitimate items, the AUC on this set is not meaningful and isn't reported.

**AI second opinion:** not measured. During the one-time runs the free models were rate-limited for 30 of 40 holdout messages and all 34 agency messages that would have gone to review, so I report no number for it.

## How the evaluation was kept honest

The git history shows the order:

1. `8367bb1` Data, duplicate-aware 60/20/20 split (seed 2026), and 40 modern ordinary texts. Written before any detection code.
2. `3aa89e5` First engine. Its dev run exposed the modern-text problem, so a second set of 40 ordinary texts was frozen *before* any fix.
3. `422e1f9` Redesign (words-only text model, points with quoted reasons) and broader rules, tuned on the dev split and the first modern set only. Agency examples added; **rules frozen** before scoring the test split, holdout or agency set.
4. `bdbf8e8` One fix after the freeze, before any held-out run: the code-theft rule missed "I accidentally sent my code to you" word order. It was found on a demo example I wrote, not on an evaluation set.
5. `5c8042e` The three held-out runs, once each.
6. `a87b8ec` One bug the test run exposed: "u won't" was read as "u won" (prize). It is fixed in the shipped version. The test numbers above are from before this fix and were not re-run.

The text model's settings (C chosen by 5-fold cross-validation on train) and its "agrees" threshold (at most 0.5% of ordinary dev texts above it, a goal set before looking) never touched the test split. The plain-Python runner reproduces scikit-learn's scores to within 0.00002, and the training script fails if it doesn't. CI re-runs only the development sets and fails if results fall below the recorded ones; the held-out sets are never run in CI.

## Limitations

- **"Low risk" is not "safe".** About 4 in 10 complete agency scam texts got no warning. New scam wording appears every month.
- **English, US-centred.** Brand domains and advice are for the US; the training data is UK and India SMS from the 2010s.
- **No sender information.** It sees only the text, not the number it came from, which carriers use heavily.
- **It reads links, it doesn't visit them.** A link on a real-looking domain can still lead somewhere bad, and a new scam domain without brand words or an odd ending looks clean.
- **Rules can be gamed** by anyone who reads them. Here that's an accepted trade for explainability.
- The modern ordinary texts were written by me, imitating real formats. They test false alarms; they are not a sample of real inboxes.

## Run it

```bash
python -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
uvicorn --factory secondlook.api:create_app --port 8000   # open http://localhost:8000
secondlook "USPS: Your package is on hold. Pay a \$1.99 redelivery fee at usps-help.top/pay"
pytest                                             # 47 tests
python eval/evaluate.py dev                        # writes eval/reports/dev.md
```

Optional second opinion: `pip install -e ".[model]"` and set `OPENROUTER_API_KEY` (free models only; anything without `:free` is refused) or `SECONDLOOK_LLM_BASE_URL` for a local Ollama. Retraining the text model needs `pip install -e ".[train]"` and `python scripts/train_model.py`.

**API:** `POST /api/check` with `{"text": "..."}` and the header `X-SecondLook: 1` returns the verdict, points, each flag (tier, title, why, quote, character offsets), each link (raw, domain, problems), named brands with how to check them, and advice. Docs at `/api/docs`.

**Privacy and security:** messages are checked in memory and never stored or logged; links are never fetched and are shown as plain text, never as clickable links. The page sets a strict Content-Security-Policy, builds all output with `textContent` (no HTML from the message is ever rendered), and the API is rate-limited per address. The demo runs on the AWS Lambda free tier with a traffic alarm.

## Sources

- Dataset: S. Mishra and D. Soni, *SMS Phishing Dataset for Machine Learning and Pattern Recognition*, Mendeley Data v1, [doi:10.17632/f45bkkt8pr.1](https://doi.org/10.17632/f45bkkt8pr.1), CC BY 4.0. The file's SHA-256 matches the published one.
- Agency examples: each item in `data/agency_examples.json` carries its source page and date. They are quoted for evaluation and remain the work of their publishers.
- Warning-sign guidance: FTC consumer advice on [text scams](https://consumer.ftc.gov/articles/how-recognize-and-report-spam-text-messages) and [gift-card scams](https://consumer.ftc.gov/articles/avoiding-and-reporting-gift-card-scams); FBI IC3 public service announcements including [the April 2024 toll-scam alert](https://www.ic3.gov/PSA/2024/PSA240412); CTIA's [7726 reporting](https://www.ctia.org/consumer-tips/how-to-report-spam).
- Typeface: [Public Sans](https://public-sans.digital.gov/) by the US General Services Administration, SIL Open Font License.

MIT licence.
