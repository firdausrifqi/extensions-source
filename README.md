# ExtensionManhwa ID

> **Unofficial personal fork** of [keiyoushi/extensions-source](https://github.com/keiyoushi/extensions-source), curated for personal use with Indonesian (`id`) and selected multi-language/English extensions. Non-commercial and open-source under **Apache License 2.0**.

## Usage (Mihon 0.20.1+)

Add the following Extension Repo URL in **Browse → Extensions → Extension repos → Add**:

```text
https://raw.githubusercontent.com/firdausrifqi/extensions-source/repo/index.pb
```

- **Signing Key Fingerprint (SHA-256):** `7af1612f520be5ffe0d49ae63239e93dd6bff70a43c9162e57c16d16bb1b5886`
- If you previously installed an extension from another repo (such as Keiyoushi), uninstall the old extension first to avoid signature conflicts.

## Summary of Modifications (Apache 2.0 §4b)

Compared to upstream `keiyoushi/extensions-source`, this fork makes the following modifications:

- **Curated build scope** (`settings.gradle.kts`, `.github/scripts/generate-build-matrices.py`, `.github/scripts/extra-extensions.txt`): builds all Indonesian (`src/id/*`) extensions plus a curated set of multi-language and English extensions.
- **Self-hosted repo publishing** (`.github/workflows/build_push.yml`, `.github/scripts/publish-repo.py`, `.github/scripts/github_utils.py`, `.github/scripts/find-base-sha.py`): signs APKs with a personal keystore and publishes `index.pb`, `index.json`, and releases to the `repo` branch of this repository.
- **Automated maintenance** (`.github/workflows/auto_update.yml`, `.github/scripts/auto-update-domains.py`, `.github/scripts/dead-strikes.json`): runs every 12 hours to sync upstream fixes from `keiyoushi/extensions-source`, check/update moved domains, and prune extensions that remain dead for 7 consecutive days.
- **Domain updates**: updates specific broken/blocked Indonesian source base URLs (e.g. VoraToon).

## Credits & Attribution

All core architecture, themes, libraries, and extension source code originate from and are credited to:

- **[Keiyoushi Extensions](https://github.com/keiyoushi/extensions-source)** and its maintainers/contributors
- **Original Tachiyomi Extensions** contributors (`Copyright 2015 Javier Tomás` and contributors)

If you want the official, full community extension repository, please use [Keiyoushi Extensions](https://keiyoushi.github.io/).

## Disclaimer

- This is an **unofficial personal fork** and is **not affiliated with, endorsed by, or maintained by Keiyoushi, Mihon, or Tachiyomi**.
- **Do not** ask for support or report issues related to this fork in the official Keiyoushi or Mihon Discord servers or GitHub issue trackers.
- This repository does not host any manga/manhwa content and has no affiliation with any content providers.

## License

```text
Copyright 2015 Javier Tomás
Modifications Copyright (c) Keiyoushi Contributors and firdausrifqi

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
```

See [LICENSE](LICENSE) for the full license text.
