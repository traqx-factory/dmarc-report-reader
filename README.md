# DMARC report reader

Opens the DMARC aggregate reports that email providers send you, and shows who is sending email as your domain. It runs entirely in your browser, and your files are never uploaded.

**[Use it online](https://traqxsoftware.com/dmarc-report-reader)**: free, with no account.

## What it does

- Opens .xml, .zip and .gz reports, as many as you like at once.
- Shows how many messages passed and failed, what receivers did with the failures, and your policy at the time.
- Groups messages by sender and says in plain words what each failure means.
- Leaves out second copies of the same report, and lists any record it couldn't understand instead of guessing.
- Saves every record as a CSV.

## What it can't do

- It reads aggregate reports only, not failure reports or TLS reports.
- It names a sender only from a domain that passed the DKIM or SPF check, or from the networks that Google, Microsoft, Amazon SES, Mailchimp and SendGrid publish. Our copy of those networks is from 23 December 2026 and isn't complete, so some of their servers show only as an address.
- The list of domains that sending services sign with is from general knowledge, and hasn't been checked with each company.
- A known name isn't proof that the mail is yours. Anyone can open an account with these services.

We aren't connected with any of the companies named here or in the code.

## Run it yourself

There is nothing to build or install. Serve the folder with any web server, because browsers don't load these scripts from a double-clicked file:

```
python3 -m http.server 8000
```

Then open http://localhost:8000. Once the page has loaded, it works with the internet switched off.

## The code

| File | What it does |
| --- | --- |
| `src/dmarc.js` | Reads the reports, adds them up and makes the CSV rows. The networks are in `NETS`, and the signing domains in `SIGNS` |
| `src/xml.js` | A small, strict XML reader. It refuses damaged files |
| `src/files.js` | Text encodings, zip, gz and CSV |
| `src/dmarc-page.js`, `src/ui.js` | The page |
| `samples/` | Made-up reports |

It uses no outside libraries. `npm test` runs the tests and needs only Node 22 or later.

The page online runs the same reading code. It also counts visits, and that someone opened a file. This copy counts nothing.

## Help

[Open an issue](https://github.com/traqx-factory/dmarc-report-reader/issues). Please don't post reports for a domain you want to keep private.

## Licence

[MIT](LICENSE), with no warranty. Built by [TRAQX Software](https://traqxsoftware.com) with help from AI tools.
