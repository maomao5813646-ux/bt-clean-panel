# bt-clean-panel

## Security patch for existing installations

See [the standalone patch](maintenance/SECURITY_PATCH.md) before using an
existing installation. Do not pipe downloads into a root shell. Older full
installers are not covered by this patch and are not recommended for new hosts
pending separate review.

## Historical panel loader fix

`v20261025-panel-loader` fixes a JavaScript syntax error in the shared panel
PHP-version helper that prevented panel dependencies from loading correctly.
The release updates the helper and the plugin-frame cache version only; it
preserves the existing Nginx and WAF protections.

See `maintenance/PANEL_LOADER.md` for the patch scope and verification commands.
