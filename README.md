# camterm

insecam.org listing harvester for Termux. Python 3, stdlib only — nothing to pip install.

```
████  ████   ███  █████ █   █ █   █  ███
█   █ █   █ █   █    █  █   █ █  █  █   █
████  ████  █████   █   █   █ ███   █████
█   █ █  █  █   █  █    █   █ █  █  █   █
████  █   █ █   █ █████  ███  █   █ █   █
```

Pick a country, get a paste-ready list of `ip:port`. Or crawl by flag, filter by port and
brand, probe liveness, pull snapshots, export txt/json/csv.

Rewritten from `AngelSecurityTeam/Cam-Hackers` and `YarBurArt/Cam-API-Enhanced` against the
current card markup. The original forked script broke on two counts: the IP regex used
unescaped dots (`.`) and the city extraction relied on `title="… in City"` slicing with
`[1::2]`, which no longer lines up with the page. This version walks the
`div.thumbnail-item` cards directly, so stream URL, brand and city all come from the same
block.

Requires Python 3.10+ (Termux ships 3.12). No third-party modules.

## install

```bash
git clone https://github.com/Unknown11BR/camterm.git
cd camterm
bash install.sh
camterm --list-countries
```

Or run it in place, no install:

```bash
python camterm.py
```

## usage

The simple path — pick a country, get a clean list to paste:

```bash
camterm
```

Prints the country table, you type a code, it prints one `ip:port` per line on stdout and
nothing else, so the list is pure. Progress stays on stderr. Add a page range inline if the
country is big: `BR 0-2` (pages are zero-based, `0` is the first page).

Everything else:

```bash
camterm -c BR --plain                    # same list, straight from the flag
camterm -c "BR 0-4"                      # inline page range
camterm -c BR --plain --urls             # full URL with the snapshot path
camterm -c BR --plain > ips.txt          # stdout is pure, pipes clean
camterm -c BR                            # rich mode: writes txt/json/csv + summary
camterm -c BR,US,JP -p all -j 3          # multi-country crawl with files
camterm -a --port 80,8080 --brand axis   # whole index, filtered
camterm -c US -p 0 --check               # TCP liveness probe
camterm -c US -p 0 --thumbs              # download one snapshot per endpoint
camterm -s                               # interactive, and also save files
camterm --parse-file page.html           # offline parser debug, no requests
```

| flag | meaning |
|---|---|
| `-c/--countries` | ISO codes, comma list, or `all`; accepts `"BR 0-4"` |
| `-a/--all-countries` | crawl the whole index |
| `-p/--pages` | `all`, `0-4`, `0,2,7-9` |
| `-n/--limit` | cap endpoints kept |
| `-j/--jobs` | parallel countries (default 2) |
| `-d/--delay` | seconds between requests (default 1.2, 0.6 interactive) |
| `-f/--format` | `txt`, `json`, `csv`, `all` |
| `-o/--out` | output directory |
| `--plain` | bare `ip:port` lines, no files |
| `--urls` | print full URLs instead of `ip:port` |
| `-s/--save` | write files in interactive/plain mode |
| `--port` | port whitelist, ranges allowed |
| `--brand` | brand substring filter |
| `--check` | TCP connect probe, sets `alive` |
| `--only-alive` | drop endpoints that failed the probe |
| `--thumbs` | fetch one JPEG per endpoint into `thumbs/<CC>/` |
| `--proxy` | `http://host:port` |

## output

`camterm-out/camterm-<label>-<timestamp>.{txt,json,csv}`

- `txt` — one URL per line, ready for `curl -O -K`
- `json` — full records with `ip, port, path, brand, city, country, cc, alive, thumb`
- `csv` — same fields, spreadsheet-safe

## notes that save you a ban

- The default `1.2s` delay is a global token bucket across all threads. Pushing `-j 6 -d 0.2`
  gets the IP throttled within a minute; `-j 1 -d 2` crawls the whole index overnight without
  trouble.
- `https://www.insecam.org` serves a bad certificate. The tool speaks plain `http://` — that
  is the site's own indexing scheme, not a downgrade on this end.
- `?COUNTER` in a path is a cache-buster placeholder the site fills in client-side. `camterm`
  replaces it with a millisecond stamp when building the URL — `?COUNTER` becomes `?_=<ms>`,
  `r=COUNTER` becomes `r=<ms>` — so the saved links resolve.
- Pagination on insecam is 1-based: the bare `/bycountry/BR/` and `?page=1` are the same page.
  `pagenavigator()` prints the last 1-based index; `camterm` maps it to `--pages 0..last-1`,
  where `0` means the bare URL. Asking for `?page=0` directly returns an unrelated slice, so
  the tool never sends it. Requests past the last page clamp to the last page and dedupe away.
- A card with no `<img src>` is a dead listing and gets skipped; that is why a country with
  `42` indexed devices can hand back fewer rows per page.
- `--thumbs` and `--check` open real connections to third-party devices. Both are off by
  default. Keep `--thumb-jobs` low.

## credits

Derived from [AngelSecurityTeam/Cam-Hackers](https://github.com/AngelSecurityTeam/Cam-Hackers)
and [YarBurArt/Cam-API-Enhanced](https://github.com/YarBurArt/Cam-API-Enhanced), both MIT.
Parsing, pagination and the CLI are rewritten from scratch; no original code remains.

## license

MIT — see [LICENSE](LICENSE).
