# Winget manifests

These YAML files under `aberoham.entra/` are formatted against Windows Package
Manager (`winget`) manifest schema `1.10.0` for submission to
[`microsoft/winget-pkgs`](https://github.com/microsoft/winget-pkgs).

On Windows, validate locally before opening a pull request against
`microsoft/winget-pkgs`:

```powershell
winget validate --manifest .\contrib\winget\aberoham.entra\
```
