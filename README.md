# CodeShield AI

CodeShield AI is a local-first, defensive code review workspace with a responsive web client, a Python API, and an Android client. The initial version runs without external AI providers or hosted services.

## Requirements

- Python 3.11 or newer
- Android Studio with Android SDK 36 and JDK 17 for the Android app
- Android Gradle Plugin 9.0.0 and Gradle 9.9.4 for Android builds

## Run the API and web client

```sh
cd backend
python3 -m codeshield
```

Open <http://127.0.0.1:8080>. The API serves the web client and stores accounts, projects, and findings in `backend/data/codeshield.sqlite3`. Set `CODESHIELD_HOST`, `CODESHIELD_PORT`, and `CODESHIELD_DB` to customize the local server.

Run the API tests with:

```sh
cd backend
python3 -m unittest discover -s tests -v
```

For Android, open `android/` in Android Studio (AGP 9.0.0, Gradle 9.9.4, compile SDK 36) and run the `app` configuration. The emulator uses `http://10.0.2.2:8080`; set `apiBaseUrl` in `android/gradle.properties` for a different development API. Cleartext HTTP is allowlisted only for the emulator host; use HTTPS for any deployed API.

## Automatic Android builds

`.github/workflows/android-build.yml` runs on every push or via **Actions → Android build → Run workflow**. It sets up JDK 17, Python, the Android SDK 36 platform/build tools, accepts SDK licenses, downloads the pinned Gradle distribution and verifies its SHA-256 before generating the Gradle Wrapper. It runs backend, Wi-Fi rule, and Android unit-test tasks, then builds a Debug APK, Release APK, and Release AAB. APKs, AAB, build report, and generated Wrapper are uploaded as the `codeshield-android-*` workflow artifact for 30 days.

Verified build: [Actions run 52438351908](https://github.com/louple815-ui/codeshield-ai/actions/runs/52438351908). Download artifact [`codeshield-android-8`](https://github.com/louple815-ui/codeshield-ai/actions/runs/52438351908/artifacts/18109677521) for:

- `android/app/build/outputs/apk/debug/app-debug.apk`
- `android/app/build/outputs/apk/release/app-release-unsigned.apk`
- `android/app/build/outputs/bundle/release/app-release.aab`
- `artifacts/android-build-report.txt`

The verified run used JDK 17 and Android SDK 36; all backend, Wi-Fi, Android unit-test, APK, and AAB tasks passed. The release outputs are unsigned because no Android signing secrets are configured in this repository.

To sign Release outputs, add these repository Actions secrets: `ANDROID_KEYSTORE_BASE64` (base64-encoded JKS file), `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, and `ANDROID_KEY_PASSWORD`. The keystore is decoded only into the runner’s temporary directory and secrets are passed only to Release build steps. Without all four secrets, the workflow still creates unsigned Release outputs and reports that they are unsigned; those files are not install-ready for distribution. No signing key is stored in this repository.

This workspace has no Git metadata or configured GitHub remote, so the workflow cannot be triggered from this environment. After these files are pushed to a GitHub repository, the first Actions run will generate and use the standard Gradle Wrapper on the runner; its scripts and JAR are included in the downloadable artifact.

## Included analysis

The local rule engine inspects common source/configuration files for selected risky patterns (including embedded credentials, unsafe SQL construction, dynamic evaluation, weak hashes, and risky container settings). It reports the matched file and line, rationale, and a remediation suggestion. Dependency manifests are identified, but dependency advisories are **not** fetched or inferred. A finding is a rule match that needs human review, not proof of exploitability.

ZIP uploads are bounded and path-checked; the service does not extract archives to disk or execute imported code. Scan findings are stored progressively per file and can be polled through the API. Projects and scan history can be deleted through the web client.

## Android Wi-Fi scanner

The Android `WIFI REAL CODE` screen reads only `WifiManager` scan results returned by the device after the user starts a scan. Android may require Nearby devices and location permissions, enabled location services, and enabled Wi-Fi; scan throttling can cause cached results or no results. The screen marks cached/unknown data, derives the channel from the reported frequency, and classifies security from advertised capabilities. These passive checks do not authenticate to, probe, or test a network, and cannot verify its actual configuration or password. The Web screen explicitly reports that browser-based radio scanning is unavailable.

The exact `WifiSecurityChecks.java` source is packaged into the Android app for display. Its pure-Java checks can be run without the Android SDK:

```sh
javac -d /tmp/codeshield-wifi-tests android/app/src/main/java/ai/codeshield/WifiSecurityChecks.java android/audit-tests/WifiSecurityChecksTest.java
java -cp /tmp/codeshield-wifi-tests ai.codeshield.WifiSecurityChecksTest
```

## Scope and security notes

This is a functional starter platform, not a production security certification. It does not yet include GitHub OAuth/import, hosted multi-agent or generative AI, dynamic testing, remote advisory feeds, encrypted-at-rest storage, or signed APK/AAB artifacts. The Android app is a native client for the shared API; it does not bundle an independent analysis engine. Do not expose the development server directly to the internet. Production use requires HTTPS, hardened deployment, backup/retention controls, rate limiting, operational monitoring, and an independently reviewed threat model.
