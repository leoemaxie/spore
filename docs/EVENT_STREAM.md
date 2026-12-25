# Event Stream and Envelopes

`--json` writes one result envelope (`spore.<cmd>.v1` or `spore.error.v1`) to
stdout. `--json-stream` emits compact NDJSON progress events (`spore.event.v1`)
followed by the same final result envelope.

```json
{"schema":"spore.event.v1","seq":1,"time":"2026-12-25T08:00:00Z","type":"scan.found","data":{"rel_path":"apps/api/.env"}}
{"schema":"spore.pack.v1","ok":true,"data":{"count":1,"bytes":512}}
```

Secret values are never emitted in any event or result envelope.
