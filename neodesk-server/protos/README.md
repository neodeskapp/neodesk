# Protocol definitions

`message.proto` and `rendezvous.proto` describe what the NeoDesk and RustDesk clients send. The Go code in `../proto` is generated from them with:

- protoc 35.1
- protoc-gen-go v1.36.11

Change a `.proto` file, then run `scripts/gen-proto.sh` from the repository root and commit both. `scripts/gen-proto.sh --check` fails when the committed Go code isn't what the `.proto` files generate.
