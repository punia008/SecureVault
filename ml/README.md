# On-device AI in SecureVault

Two kinds of AI, both running **on the phone**. Nothing is uploaded.

| | What it is | Where it runs | Which phones |
|---|---|---|---|
| **Scam-site model** (ours) | Machine learning: logistic regression over hashed letter patterns of a site name (3 to 5 letters, words, ending, length, digits, hyphens). Trained here, 0.5 MB (`app/src/main/assets/ai/scam_sites.svm`). | `SiteAi.kt`, inside the link check (Share → *Is this link safe?*, and QR codes that open a website) | Every phone |
| **Gemini Nano** (Google) | A small large-language model built into Android through AICore. We use ML Kit's GenAI Prompt API (`com.google.mlkit:genai-prompt`). | `AiExplainer.kt`: writes a 2-3 sentence explanation of a link or UPI check, in English or Hindi | Only phones with AICore and Gemini Nano: Pixel 9 and later, Galaxy S25 and later, and other recent flagships. Other phones show nothing. |

**Who decides.** The verdict (*Dangerous* / *Suspicious* / *No known problems*) comes from the block
lists, the rules and the scam-site model. Gemini Nano only explains; it can't change the verdict, and
what the user shared is fenced off in the prompt so the model doesn't obey it.

## Scam-site model: data and results

- **Scam sites:** 160,000 names sampled from [Phishing.Database](https://github.com/mitchellkrogza/Phishing.Database)
  (`phishing-domains-ACTIVE.txt`, MIT License, © Mitchell Krog).
- **Normal sites:** 100,000 names (every 10th) from the [Majestic Million](https://majestic.com/reports/majestic-million)
  (CC BY 3.0, © Majestic-12 Ltd), half of them also with a common subdomain (`m.`, `mail.`, `login.`...)
  so that "has a subdomain" alone doesn't look like a scam. Sites that are also in the phishing list were removed.
- **Test:** 15% of **sites** (not rows) kept aside, so no site is in both training and test.
- **Skip list:** the top 20,000 Majestic sites (`popular_sites.txt`, minus free-hosting platforms such as
  `vercel.app` or `blogspot.com`, where anyone can make a page). Scammers copy big brand names, so the
  model rates real brand sites (amazon.in: 99%) as suspicious; the app doesn't ask the model about them.

Results on the 37,445 test names (`scam_sites_report.txt`):

| Flag at | Catches unseen scam sites | Wrongly flags normal sites |
|---|---|---|
| 50% | 82.8% | 7.47% |
| 90% | 64.6% | 0.61% |
| **95% (used)** | **58.3%** | **0.24%** |

So: one signal among many. A flag alone makes a link *Suspicious*; with one more warning sign
(a risky ending such as `.xyz`, http, a scam word) it becomes *Dangerous*. It reads only the name,
never the page. Normal test sites come from a list of popular sites; small real shops may be flagged
a little more often than 0.24%.

## A message model was tried and NOT shipped

A model for scam **messages** (SMS) was trained on the public [SMS Spam Collection](https://archive.ics.uci.edu/dataset/228/sms+spam+collection)
(UCI, CC BY 4.0) plus 80 example Indian messages written for this (`data/india_messages.tsv`).
On the public (UK) test set it caught 91.6% of spam with 0.1% false alarms, but on Indian messages it
missed most scams (Hindi ones especially) and flagged a normal salary SMS. No openly licensed Indian
scam-SMS dataset was found, so it is not in the app. Messages are explained by Gemini Nano instead,
where the phone has it.

## Retrain

```bash
mkdir -p /tmp/sv-ml && cd /tmp/sv-ml
curl -fsSLO https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-domains-ACTIVE.txt
curl -fsSL https://downloads.majestic.com/majestic_million.csv | awk -F, 'NR>1 && NR%10==2 {print $3}' > benign.txt
python3 -I path/to/ml/prepare_hosts.py phishing-domains-ACTIVE.txt benign.txt .
python3 -I path/to/ml/train.py host hosts_train.tsv hosts_test.tsv scam_sites.svm report.txt   # pure Python, about 20 minutes
```

Then copy `scam_sites.svm` to `app/src/main/assets/ai/`, regenerate
`app/src/test/resources/ai/site_vectors.tsv` with `try_model.py`, and run `SiteAiTest`: it checks that
the app scores names exactly like `features.py`.
