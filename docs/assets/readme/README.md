# README pictures

The README's console pictures, in dark and light, come from a running
console with made-up demo data (devseed demo, renamed to the sample company
Fernhill IT, as the website's screenshots are). To take them again, start
such a console (the website repository's `shots/console.sh up <this
checkout>` does it, as https://desk.fernhill-it.de on 127.0.0.1:25443) and
run:

```sh
ND_URL=https://desk.fernhill-it.de ND_RESOLVE=desk.fernhill-it.de:443=127.0.0.1:25443 \
  ND_ADMIN_PASSWORD_FILE=<file> node docs/assets/readme/src/make.mjs
```

`ND_RESOLVE` points the browser's name lookup at the proxy and accepts its
certificate; leave it out for a console with a real address.

It takes the pages at 1440 by 900 at 2x into `src/raw/` (not in git), draws
the hero and the feature graphics with the logo's shapes behind them, and
scales the screenshots of "More of the console" to 1600 by 1000.
`--no-shots` draws again from the last raw screenshots. Playwright comes
from `web-ui/node_modules`, or from `PLAYWRIGHT_MODULE`.
