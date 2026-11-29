# Where the branding lives

## Two brandings that do not know each other

There are two things called branding, with separate storage and no code
that copies one into the other:

| | Console appearance (this package) | Client branding (the server) |
|---|---|---|
| What it is | How the web console looks: name, logo, theme, colours, wallpapers, sign-in page, custom CSS | What desktop clients show: company name, phone, e-mail, website, accent colour, support contact, a logo, colours |
| Storage | table `branding_config` (one row per setting), profiles in `branding_profiles` | keys `branding_company_name`, `branding_phone`, `branding_email`, `branding_website`, `branding_accent_color`, `branding_support_contact`, `branding_colors`, `branding_logo`, `branding_revision` in `server_config` |
| Written by | `SaveBranding`, `ResetBranding` (Node: `services/brandingService.js`) | `POST /api/branding` of the Go API (`handleSaveBranding` in `api/branding_handlers.go`) |
| Read by | the console and its pages, `/css/branding.css`, `/api/nd/appearance` | `GET /api/branding` of the Go API, the heartbeat of RustDesk clients |
| Edited in | Settings, Appearance | Main, Client Branding (`/api/client-branding`, which only passes the request on to the Go API through `neodeskApi.getBranding` and `saveBranding`) |
| Revision | `Service.Revision()`, from `MAX(updated_at)` of `branding_config` | `branding_revision`, written at every save |

`spec/data.md` (open question 6) asked how the two are kept in line. The
values are not: `brandingService.js` never called the Go API, and
`branding_handlers.go` never reads `branding_config`. Changing the app
name in the console does not change the company name clients see, and the
other way round. What both obey is the branding mode (next section).
`GET /api/nd/branding` (`bd-api.routes.js:525`) answers desktop clients
from the console side alone (`appName` as `company_name`,
`colors.accentBlue` as `accent_color`) and never looks at the server's
keys. Its `support_contact` reads a setting that does not exist and is
always empty, while the server has a `branding_support_contact` (BUGS BR6).

## The branding mode

A server is in one of two modes (package `brandmode`):

| Mode | What is shown |
|---|---|
| `neodesk`, the default | NeoDesk's name, logo and colours everywhere. What the hoster stored stays stored and is not applied. |
| `custom` | What the hoster stored. A field left empty is the NeoDesk default of that field. Every mail and every page a customer sees carries the "Powered by NeoDesk" badge. |

The mode is the row `branding_mode` of `server_config`. It lives there,
and not in `branding_config`, because `server_config` is the one table
both sides read: the API server answers `GET /api/branding` without the
console, also on a server whose console is switched off, and the console
works on the server's database and reads `server_config` in many places.
Only the console writes it (`Service.SetMode`).

Who obeys it:

- Console appearance: `Service.GetBranding` returns the settings in
  effect, which every page, stylesheet and mail reads. In NeoDesk mode
  they are `DefaultBranding()`. `Service.StoredBranding` returns what is
  stored, for the settings page, the export and a backup.
- Client branding: `loadBrandingConfig` in `api/branding_handlers.go`
  returns `defaultBrandingConfig()` in NeoDesk mode, with revision "0",
  which tells a desktop client there is nothing of the server's own to
  apply. `GET /api/branding/stored` (admin) returns what is stored.
  The answer names the mode (`mode`) and says whether a desktop client
  must show the badge (`powered_by`, the server's decision). The same
  object goes out with enrollment and pairing. Its ETag is made of the
  revision, the mode and the badge, because the last two can change
  without a save of the client branding; a custom server whose client
  branding was never saved sends revision "1", so a client does not take
  it for a server without branding.
- The mail footer's contact falls back to the client branding's company,
  e-mail and website only in custom mode (`mail.Service.Contact`).

Two settings are no part of a brand and apply in both modes: `themeMode`
(light, dark and "as the visitor's system" are all NeoDesk's palettes)
and `appearanceSchemaVersion`.

A server gets its mode at the first load after the upgrade
(`Service.loadMode`): `custom` when its stored branding differs from the
defaults in anything that is part of a brand, in either store (a name, a
logo, a colour, a contact, a switched-off "powered by" line), `neodesk`
otherwise. So nothing looks different after the upgrade, except that a
custom server that had switched the "powered by" line off shows it again. A
server whose console never ran has no row; the API server then decides the
same way from the client branding alone, at every read.

Nothing guesses from the name "NeoDesk" any more whether a server is
branded. A stock RustDesk client gets `display-name` in custom mode
whenever a product name is stored.

### The badge and its gate

In custom mode every mail and every page a customer sees carries the
"Powered by NeoDesk" badge; in NeoDesk mode none does
(`Service.PoweredBy`). Whether a server may hide it is decided in one
place, package `gate` (`gate.HidePoweredBy`), which answers no for every
server today.

`showPoweredBy` and `agentShowPoweredBy` are the two stored switches from
before the mode. They switch the line "Powered by NeoDesk" with the
version on the sign-in page and in the console's sidebar, and the same
line on the public download page. Their rows and values stay. In NeoDesk
mode the line is NeoDesk's own and on, as on a server that never touched
the switches. In custom mode, while the gate is closed, both are treated
as on, and `SaveBranding` drops an attempt to turn one off. The settings
in effect (`GetBranding`) hold that answer instead of the stored value,
and routes send it; the browser never decides. On a server that may hide
the badge the stored switches count again, for the line and for the
badge. The bootstrap carries the gate's answer as
`branding.canHidePoweredBy`, so the settings page can show the switches on
a server that may use them, and `/console-boot.js` carries `poweredBy`,
the answer for the badge.

## `branding_config`

`key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at` (text
`YYYY-MM-DD HH:MM:SS` on SQLite, `TIMESTAMPTZ` on PostgreSQL). Created by
`store.Migrate`. Not shared with the signal server.

- One row per setting that was ever saved. A missing row means the
  default. `ResetBranding` deletes every row.
- Every value is text. `colors` is a JSON object of the colours that were
  given, `loginSlides` a JSON list of cleaned slides.
- `appearanceSchemaVersion` is written as "2" by every save.
- Rows whose key is no setting are ignored when loading. (A row named
  like something every JavaScript object has, such as `constructor`,
  becomes a key of the settings object. No save writes such a row.)
- Saves are one transaction: `INSERT ... ON CONFLICT(key) DO UPDATE`,
  with `updated_at` set to the database's current time.
- On a SQLite file from before 3.0 the table has no `updated_at` column
  and cannot get one (BUGS D17). Loading works there, the revision is the
  current time, and every save fails.

## The cache and the revision

`LoadBranding` reads all rows over the defaults and the mode, and keeps
the stored settings and the settings in effect until the next load. It runs at start and at the end of every `SaveBranding`
and `ResetBranding`. `GetBranding` never reads the database.

The cache is the one copy every route reads; every write of the
settings goes through this service and reloads it. Rows written into
`branding_config` past the service show at the next write or start. The
restore of a full backup is such a writer (BUGS BR14), as it was in Node.

While the Node console still runs behind the Go one, it keeps its own
cache, filled once at its start. The routes it still answers that read
the branding (`GET /api/remote/login-info`, `guest-info`) show the
settings of that moment until the remote routes move (BUGS BR17).

The revision is:

| State | Revision |
|---|---|
| before the first load | `0` |
| rows exist (Node) | `MAX(updated_at)` as text, with everything but letters, digits, `.`, `_`, `-` removed. SQLite: `2026-11-10010551`. PostgreSQL: the time as JavaScript prints a date, `TueNov102026010551GMT0000CoordinatedUniversalTime` |
| no rows, no readable time, or the load failed | the current time in milliseconds, base 36 |

The Go console's revision is eight hex digits of a hash of the rows in
effect (`modeRevision`): all rows in custom mode, only the rows that apply
in every mode in NeoDesk mode.

On PostgreSQL the Node text depends on the time zone of the process, as it did
in Node. For zones other than UTC Node printed the zone's long English
name ("Central European Standard Time"); Go has no such names, so
`Options.ZoneName` can supply one and the zone's abbreviation is used
otherwise. The revision is only compared for change, never parsed.

## `branding_profiles`

`id, name UNIQUE, description, data, is_active, created_at, updated_at`.
`data` is the JSON of a theme: what `ExportPreset` returns when the
profile is made from the current settings, or `{version: "1.0", type:
"neodesk-theme", branding: ...}` when the caller sends settings.
`is_active` is 1 for the profile applied last.

The list is sorted by name: without regard to ASCII case on SQLite, by
the collation of the database on PostgreSQL.

## Files

| What | Where (Node) | Option |
|---|---|---|
| Logo and background pictures: `logo-<16 hex><ext>` (2 MB), `bg-<16 hex><ext>` (8 MB) | `<DATA_DIR>/uploads`, served as `/uploads/` | `UploadsDir` |
| Installed fonts: `<name>/font.css`, `<name>/<name>-<weight>.woff2` or `<name>/<name>.ttf`, `<name>/meta.json` for uploads | `<console>/public/fonts`, served as `/fonts/` | `FontsDir` |
| An uploaded font before it is installed: `font-upload-<ms>.ttf` or `.woff2` | `<console>/data/tmp` | `TempDir` |
| Optional list of more font families for the search | `<console>/data/google-fonts-cache.json` | `FontCacheFile` |
| Built-in themes | `<console>/themes/*.json` | `ThemesDir` |
| Built-in palettes | `<console>/config/theme-palettes.json` | `PalettesFile` |
| Default favicon | `<console>/public/favicon.svg` | `FaviconFile` |

`<console>` is the folder of the Node console (`web-nodejs`). Fonts and
the temporary folder sit in the program's folder, not in the data
folder; an install that replaces the program folder on update loses its
fonts (BUGS BR8).
