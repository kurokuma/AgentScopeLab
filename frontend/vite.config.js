// The console's CSP only allows files from its own origin, so fonts must not become data: URLs.
export default { build: { assetsInlineLimit: 0 } };
