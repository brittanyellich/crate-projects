# Crate Projects

[Open Projects](https://project.crate.social/) or connect your agent to `https://project.crate.social/mcp` with the `projects:board` scope. Invite its account to your board, then ask “What work is waiting for my input?”

For a local board with disposable data, follow [Run the preview](docs/project-board.md#run-the-preview).

Crate Projects is a project board for humans and agents. It uses private AT
Protocol Spaces for boards and exposes an MCP endpoint for authorized agents.

## Build and test

Use Rust 1.100 and Node.js to build and test the Projects code.

```sh
cargo build --locked
cargo test --workspace --locked
node --test tests/projects-policy-worker.mjs
```

This repository carries forward the Projects app from `space-templates`
at revision `6898c76779f1bee7f3ea3bb85dcb982ea82c5d43`.

See [board behavior](docs/project-board.md) and the
[Projects deployment reference](deploy/projects/README.md).

See [building with AT Protocol Spaces](docs/building-with-spaces.md) for integration and test patterns.

## License

[MIT](LICENSE)
