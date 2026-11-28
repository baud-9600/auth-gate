# auth-gate

[![build](https://github.com/baud-9600/auth-gate/actions/workflows/build.yml/badge.svg)](https://github.com/baud-9600/auth-gate/actions/workflows/build.yml)

A small CGI gate for OpenBSD's httpd and slowcgi that serves a static site only
to browsers that run a tiny JavaScript challenge. It is a crawler filter, not
authentication: any client that executes JavaScript and keeps cookies gets in.

The program is a CGI script. Without the access cookie it returns a JavaScript
snippet that sets the cookie and reloads the page; with the cookie it serves
the requested file from `DOCROOT` (`/htdocs/asdfghasdfgh.de`). Paths are
checked with `realpath()` and a prefix check, files are opened with
`O_NOFOLLOW`, and the process is limited with `unveil()` and `pledge()`.

The idea comes from
[this post](https://her.esy.fun/posts/0031-how-i-protect-my-forgejo-instance-from-ai-web-crawlers/index.html).
The source is mirrored on [GitHub](https://github.com/baud-9600/auth-gate) and
[mk.gothub.org](https://mk.gothub.org/?action=summary&path=auth-gate.git).

## Building

OpenBSD, with `cc` and `slowcgi`:

```sh
cc -O2 -Wall -Wextra -o auth-gate auth-gate.c
# -> ./auth-gate
```

## Configuration

| Constant | Default | Effect |
|---|---|---|
| `DOCROOT` | `/htdocs/asdfghasdfgh.de` | directory the CGI may serve |
| `COOKIE_NAME` | `Yogsototh_opens_the_door` | access cookie name |
| `COOKIE_VALUE` | `1` | expected cookie value |

Change the constants before building. The cookie is not a secret: it is set by
the JavaScript for every browser, and it only turns away clients that do not
run JavaScript.

## Deploying

Run `auth-gate` as the CGI for the site under httpd(8) and slowcgi(8). The
program reads `REQUEST_URI` and `HTTP_COOKIE` and serves files below
`DOCROOT`; it does not proxy to another backend. Set `DOCROOT` to the site's
document root.

## Status

Experimental, and written with an LLM: review it before exposing a site. It
does not authenticate users; it only filters non-JavaScript crawlers. It is
OpenBSD-specific (`unveil`, `pledge`).

Release `v0.1.0`.

## License

ISC, as stated in the source header. © 2025 Manuel Kuklinski.
