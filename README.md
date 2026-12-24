# ps5-payload-websrv-lite

A stripped-down build of `ps5-payload-websrv` for [PS5_MihawkOS](https://github.com/mihawk-99/PS5_MihawkOS).
It keeps only the two services MihawkOS uses and drops the web UI, filesystem
browser, mDNS discovery, SMB client, title/homebrew launchers, and
libmicrohttpd.

## Endpoints

- `GET /version` - returns `{"tag": "...", "date": "...", "time": "...", "api": 1}`.
- `POST /elfldr` - starts an ELF payload from a `multipart/form-data` body.

`POST /elfldr` accepts these form fields:

- `elf` - the payload bytes.
- `args` - space-separated arguments, with `\` escaping spaces.
- `pipe` - `1` streams the payload's stdout/stderr back as a chunked response;
  `0` (or absent) returns immediately.
- `env` - optional environment variables.
- `cwd` - optional working directory (default `/`).

The server responds with HTTP 200 after the payload has been launched.

## Building

With the payload SDK installed:

```console
export PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk
make -f Makefile.ps5
```

For a host-side build used only for testing:

```console
make -f Makefile.pc
```

The PS5 binary links only `libkernel_sys`; no libmicrohttpd, microdns,
libsmb2, SceSsl, SceHttp, SceUserService, or SceAppInstUtil dependency remains.

## License
Unless otherwise explicitly specified inside individual files, the source code
included with ps5-payload-websrv is licensed under the GPLv3+.
