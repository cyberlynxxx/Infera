# IDE Integration (`infera lsp`)

`infera` ships a pure-Python JSON-RPC 2.0 Language Server (`infera lsp`) communicating over `stdin`/`stdout` with standard `Content-Length` framing. It publishes real-time diagnostics on open/change/save and exposes executable Quick Fixes (`textDocument/codeAction`) for auto-fixable findings.

## Verify the server command

```bash
infera lsp --help
which infera   # Windows PowerShell: Get-Command infera
```

## Neovim (`nvim-lspconfig` / built-in `vim.lsp`)

```lua
vim.api.nvim_create_autocmd({ "FileType" }, {
  pattern = { "terraform", "hcl", "yaml", "json", "python", "dockerfile" },
  callback = function(ev)
    vim.lsp.start({
      name = "infera-lsp",
      cmd = { "infera", "lsp" },
      root_dir = vim.fs.root(ev.buf, { ".infera.yml", ".git" }) or vim.fn.getcwd(),
    })
  end,
})
```

## VS Code (Generic LSP Client)

Using any stdio LSP client extension (such as a minimal TypeScript extension wrapping `vscode-languageclient`):

```json
{
  "command": "infera",
  "args": ["lsp"],
  "documentSelector": [
    { "scheme": "file", "language": "terraform" },
    { "scheme": "file", "language": "yaml" },
    { "scheme": "file", "language": "json" },
    { "scheme": "file", "language": "python" },
    { "scheme": "file", "language": "dockerfile" }
  ]
}
```

## Antigravity / Custom Clients

Configure the client to spawn `infera lsp` over stdio. Capabilities advertised on `initialize`:

- `textDocumentSync`: `1` (Full document sync)
- `codeActionProvider`: `true` (returns `quickfix` `WorkspaceEdit` patches from `infera.engine.autofix`)
