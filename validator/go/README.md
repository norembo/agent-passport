# VAP validator (Go)

Go port of `validator/validate.py` (issue #8). Same checks: message
structure, agent identity, protocol version, task structure, unsupported
types (aliases produce a warning), state transitions with `--sequence`,
and the payment human-approval rule. Exit code `0` = all valid, `1` =
errors. No external dependencies.

## Build

```bash
cd validator/go
go build -o vap-validate .
```

## Run

```bash
# from validator/go, against the shared examples:
go run . ../../examples/*.json
go run . --sequence ../../examples/01-task-offer.json \
    ../../examples/02-task-accept.json ../../examples/03-task-result.json

# or with the built binary, from the repository root:
./validator/go/vap-validate examples/*.json
```

Example output:

```text
../../examples/01-task-offer.json OK
```

Invalid messages print `KLAIDOS: ...` (same messages as the Python
validator) and exit non-zero.

## Test

```bash
cd validator/go
go test ./...
```

Tests validate every `examples/*.json`, run the offer → accept → result
sequence, and reject a table of invalid messages.
