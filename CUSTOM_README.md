# SiYuan Fork (`schumilton/siyuan`) — Eigene Anpassungen & TrueNAS-Setup

Dieses Dokument beschreibt alle eigenen Anpassungen gegenüber dem Upstream-Repository `siyuan-note/siyuan` (Basis `v3.8.12`), den automatischen Multi-Arch-Docker-Build auf GHCR sowie die funktionierende TrueNAS-Konfiguration.

---

## 1. Übersicht der Anpassungen

### 1.1 Drittanbieter-Sync & Snapshots standardmäßig aktiviert (`37ea7ff891`)
S3-, WebDAV- und Local-Sync sowie lokale/Drittanbieter-Snapshots funktionieren standardmäßig ohne kostenpflichtigen Account und ohne SiYuan-Cloud-Login:
- `kernel/model/conf.go`: `IsPaidUser()` gibt standardmäßig `true` zurück.
- `app/src/util/needSubscribe.ts`: `isPaidUser()` gibt standardmäßig `true` zurück.
- `kernel/model/sync.go` (`syncAdmission`), `kernel/model/asset_download.go` (`checkAssetDownloadAccess`) und `kernel/api/sync.go` (`performSyncContract`): Die Prüfung `Conf.GetUser() == nil` greift nur noch beim offiziellen Provider `conf.ProviderSiYuan`.
- **Unverändert:** `IsSubscriber()` und `needSubscribe()` für SiYuans eigene Cloud-Dienste (Cloud Sync, Cloud Inbox, Cloud-CDN, Cloud-Erinnerungen) bleiben unangetastet.

### 1.2 Eigene externe TLS-Zertifikate mit automatischem Hot-Reload (`71cf5c0bee`)
SiYuan unterstützt zwei neue Environment Variables für extern verwaltete Zertifikate (z. B. Tailscale-Zertifikate):
- `SIYUAN_TLS_CERT_FILE`: Pfad zum Server-Zertifikat im Container (z. B. `/certs/ts.crt`)
- `SIYUAN_TLS_KEY_FILE`: Pfad zum Private Key im Container (z. B. `/certs/ts.key`)

Verhalten:
- `kernel/util/cert.go` (`CustomTLSCertPaths`, `GetOrCreateTLSCert`): Wenn beide Variablen gesetzt sind, nutzt SiYuan direkt diese Dateien, erzeugt keine eigene lokale CA und überschreibt das Zertifikat nicht wegen fehlender Container-IPs.
- `kernel/util/tls_cert_manager.go` (`tlsCertificateFilesUnchanged`, `getCustomCertificate`): Prüft beim TLS-Handshake Änderungszeit und Dateigröße von Zertifikat und Key und lädt erneuerte Zertifikate automatisch per Hot-Reload nach (kein Container-Neustart bei Erneuerung nötig).
- `kernel/util/tls_cert_manager_test.go`: Unit-Test `TestCustomTLSCertificateSkipsIPRegenerationAndHotReloads` prüft das Überspringen der IP-Regenerierung und den Hot-Reload.

### 1.3 Schneller Docker-Start auf TrueNAS / ZFS (`f33d5087dd`)
Im Upstream-Entrypoint blockierte `chown -R "${PUID}:${PGID}" /opt/siyuan` auf overlay2/ZFS beim Copy-Up von 1.945 Dateien (~320 MB):
- `Dockerfile`: `RUN chmod -R a+rX /opt/siyuan` setzt die Leserechte für alle Benutzer bereits zur Build-Zeit.
- `kernel/entrypoint.sh`: Führt `chown -R` nur noch auf `/home/siyuan` und `${WORKSPACE_DIR}` aus (Startup-Zeit < 1 Sekunde).

### 1.4 Automatischer Multi-Arch GHCR-Build (`.github/workflows/ghcr-docker.yml`, `12a8d8d3b6`)
Bei jedem Push auf `master` (außer reine `*.md`-, `docs/**`- oder `screenshots/**`-Änderungen) sowie manuell über `workflow_dispatch` baut GitHub Actions automatisch Images für `linux/amd64` und `linux/arm64` (mit vorgebautem `b3log/siyuan` ONNX-Artefakt) und pusht sie nach GitHub Container Registry:
- `ghcr.io/schumilton/siyuan:latest`
- `ghcr.io/schumilton/siyuan:v<version>-custom`
- `ghcr.io/schumilton/siyuan:sha-<short_sha>`

---

## 2. TrueNAS Custom App Konfiguration

> **Hinweis:** Das Package `siyuan` auf GitHub sollte unter *Package settings* auf **Public** stehen, damit TrueNAS ohne Token pullen kann.

| Bereich | Einstellung | Wert |
|---|---|---|
| **General** | Application Name | `siyuan` |
| **Image** | Repository | `ghcr.io/schumilton/siyuan` |
| | Tag | `latest` |
| | Pull Policy | `Always pull image` |
| **Container** | Entrypoint | *(leer lassen)* |
| | Command | `serve`, `--ssl` *(2 separate Einträge)* |
| | Timezone | `Europe/Berlin` |
| | Restart Policy | `Unless Stopped` |
| **Env Vars** | `PUID` | `568` |
| | `PGID` | `568` |
| | `SIYUAN_ACCESS_AUTH_CODE` | `<dein-starkes-passwort>` |
| | `SIYUAN_TLS_CERT_FILE` | `/certs/ts.crt` |
| | `SIYUAN_TLS_KEY_FILE` | `/certs/ts.key` |
| **Security** | Privileged | `false` *(aus)* |
| | Custom User | `false` *(aus — Entrypoint wechselt selbst per `su-exec` auf `568:568`)* |
| **Network** | Host Network | `false` *(aus)* |
| | Ports | Host `6806` → Container `6806` (`TCP`) |
| **Portal** | Name / Protocol / Port / Path | `Web UI` / `HTTPS` / `6806` / `/` *(Use Node IP: an)* |
| **Storage #1** | Workspace | `Host Path`, Read Only: `false`, Mount Path: `/siyuan/workspace`, Host Path: `/mnt/ErayData/Applications/SiYuan/workspace` |
| **Storage #2** | Zertifikate | `Host Path`, Read Only: `true`, Mount Path: `/certs`, Host Path: `/mnt/ErayData/Applications/Tailscale` |

### Berechtigungen für `/certs` (UID/GID `568`)
Damit SiYuan (`PUID=568`, `PGID=568`) Zertifikat und Key im Read-Only-Mount `/certs` lesen darf:
- Zertifikats-Verzeichnis: Gruppe `568` mit Leserechten (`750`):
  ```bash
  sudo chgrp 568 /mnt/ErayData/Applications/Tailscale && sudo chmod 750 /mnt/ErayData/Applications/Tailscale
  ```
- Im Erneuerungsskript direkt nach `tailscale cert ...`:
  ```bash
  chgrp 568 "$CRT" "$KEY"
  chmod 644 "$CRT"
  chmod 640 "$KEY"
  ```

### Verifikation auf TrueNAS
```bash
sudo docker logs ix-siyuan-siyuan-1 --tail 30
```
Erwartete Logzeilen:
- `using custom TLS certificates [/certs/ts.crt, /certs/ts.key]`
- `fixed port service [0.0.0.0:6806] is running`

---

## 3. Upstream-Updates einpflegen

```bash
git fetch upstream
git merge upstream/master
git push origin master
```
Durch den Push auf `master` baut `.github/workflows/ghcr-docker.yml` automatisch ein aktualisiertes `ghcr.io/schumilton/siyuan:latest`-Image.

---

## Lizenz
Dieses Repository steht weiterhin unter der **AGPL-3.0** ([LICENSE](LICENSE)). Gemäß Abschnitt 5 der AGPL-3.0 sind alle Modifikationen hiermit dokumentiert.
