# Publishing `keyhound` to crates.io & AUR (`yay`)

Everything is pre-configured for both registries. Follow these steps once you have your GitHub repo, crates.io token, and AUR SSH key ready.

---

## 1. Push to GitHub & Tag `v0.1.0`

Replace `legitbizxyz` in [Cargo.toml](Cargo.toml), [aur/PKGBUILD](aur/PKGBUILD), and [aur/.SRCINFO](aur/.SRCINFO) with your actual GitHub username, then push:

```bash
cd keyhound
git init
git add .
git commit -m "Initial release v0.1.0"
git branch -M main
git remote add origin https://github.com/legitbizxyz/keyhound.git
git push -u origin main
git tag v0.1.0
git push origin v0.1.0
```

---

## 2. Publish to crates.io (`cargo install keyhound`)

1. Create an API token at <https://crates.io/settings/tokens> (scope: `publish-new` and `publish-update`).
2. Authenticate Cargo and publish:

```bash
cargo login
cargo publish --dry-run   # verify everything packages cleanly
cargo publish
```

Once published, anyone can install it with:

```bash
cargo install keyhound
```

> **Tip**: If the name `keyhound` is already taken on crates.io, change `name = "keyhound"` in `Cargo.toml` (e.g. `keyhound-cli`) while keeping `[[bin]] name = "keyhound"` so the installed binary is still named `keyhound`.

---

## 3. Publish to AUR (`yay -S keyhound`)

`yay` installs packages from the **Arch User Repository (AUR)**.

1. Create an AUR account at <https://aur.archlinux.org/register> and add your SSH public key in your AUR account profile.
2. Compute the real SHA-256 checksum of your release tarball (AUR rejects `SKIP` on non-`-git` packages):

```bash
curl -sL https://github.com/legitbizxyz/keyhound/archive/refs/tags/v0.1.0.tar.gz | sha256sum
```

3. Put that checksum into `sha256sums=('...')` in `aur/PKGBUILD` (and `aur/.SRCINFO` — or on Arch Linux run `updpkgsums && makepkg --printsrcinfo > .SRCINFO`).
4. Clone the new AUR package repo and push:

```bash
git clone ssh://aur@aur.archlinux.org/keyhound.git /tmp/aur-keyhound
cp aur/PKGBUILD aur/.SRCINFO /tmp/aur-keyhound/
cd /tmp/aur-keyhound
git add PKGBUILD .SRCINFO
git commit -m "Initial import: keyhound 0.1.0"
git push origin master
```

Once pushed, Arch / Manjaro / EndeavourOS users can install it with:

```bash
yay -S keyhound
```
