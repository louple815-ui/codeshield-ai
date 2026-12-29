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

Open <http://127.0.0.1:8080>. The API serves the web client and stores accounts, projects, and findings in `backend/data/codeshield.sqlite3`. Set `CODESHIELD_HOST`, `CODESHIELD_PORT`, and `CODESHIELD_DB` to customize the local server. `GET /api/health` is an unauthenticated liveness/readiness check that also verifies SQLite.

Run the API tests with:

```sh
cd backend
python3 -m unittest discover -s tests -v
```

For Android, open `android/` in Android Studio (AGP 9.0.0, Gradle 9.9.4, compile SDK 36) and run the `app` configuration. In the login screen, **Tester la connexion à l’API** calls `/api/health` and reports the configured URL and connection error.

- **Android Emulator:** `10.0.2.2` is the Android Emulator's special alias to the host computer. The default `http://10.0.2.2:8080` is correct for the emulator. `10.10.2.2` is not that alias.
- **Physical Android device + development server on the same LAN:** the phone cannot use `localhost` (that is the phone), and `10.0.2.2` only targets the emulator host alias. Start the server bound to a reachable interface, for example `CODESHIELD_HOST=0.0.0.0 python3 -m codeshield`, allow TCP port 8080 through the host firewall on the trusted LAN, then set the machine's actual LAN IP when building: `cd android && ./gradlew -PapiBaseUrl=http://<LAN-IP>:8080 :app:assembleDebug`. The Debug variant permits cleartext HTTP for local development; do not use that mode on an untrusted network.
- **Remote server / Release build:** deploy the API behind a valid HTTPS endpoint and build with `./gradlew -PapiBaseUrl=https://<your-api-host> :app:assembleRelease`. Release network policy rejects cleartext HTTP. There is no remote backend provisioned by this repository.

The backend defaults to binding only `127.0.0.1` as a safe local-development default. A physical phone cannot reach that loopback listener. Binding `0.0.0.0` exposes the development server on all host interfaces; use it only on a trusted network and never expose this unaudited development server directly to the internet.

## Automatic Android builds

`.github/workflows/android-build.yml` runs on every push or via **Actions → Android build → Run workflow**. It sets up JDK 17, Python, the Android SDK 36 platform/build tools, accepts SDK licenses, downloads the pinned Gradle distribution and verifies its SHA-256 before generating the Gradle Wrapper. It runs backend, Wi-Fi rule, offline-analyzer, and Android unit-test tasks, then builds a Debug APK, Release APK, and Release AAB. APKs, AAB, build report, and generated Wrapper are uploaded as the `codeshield-android-*` workflow artifact for 30 days.

The branded Android build at [commit `8484f93`](https://github.com/louple815-ui/codeshield-ai/commit/8484f938e6a9fa373f04887f41a62a1c4c239230) passed [Actions run 52452295511](https://github.com/louple815-ui/codeshield-ai/actions/runs/52452295511). Download artifact [`codeshield-android-16`](https://github.com/louple815-ui/codeshield-ai/actions/runs/52452295511/artifacts/18115287999) for the Debug APK, unsigned Release APK, Release AAB, build report, and generated Gradle Wrapper. Exact package sizes from that run: Debug APK **2,728,004 bytes**, unsigned Release APK **2,245,266 bytes**, and Release AAB **2,245,563 bytes**. The roughly 1.57 MB increase over the prior Release APK is the optimized supplied logo/wolf art, icon variants, and startup animation code; no dummy padding was added.

An APK is the directly installable package; an AAB is a publishing bundle from which Google Play generates device-specific APKs. The installed footprint varies with Android version, device configuration, optimized code, and app data. It was not measured on a physical device here. The 2.2 MB figure was the compressed Actions artifact containing all packages, reports, and wrapper files, not the APK size.

To sign Release outputs, add these repository Actions secrets: `ANDROID_KEYSTORE_BASE64` (base64-encoded JKS file), `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, and `ANDROID_KEY_PASSWORD`. The keystore is decoded only into the runner’s temporary directory and secrets are passed only to Release build steps. Without all four secrets, the workflow still creates unsigned Release outputs and reports that they are unsigned; those files are not install-ready for distribution. No signing key is stored in this repository.

The Android Gradle Wrapper is bootstrapped and generated on the GitHub Actions runner because the wrapper is not checked into this repository.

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

## Android offline security center

The Android dashboard includes a local static analyzer for one pasted or selected text source file at a time. Its 10 built-in checks cover hardcoded-secret patterns, cleartext traffic, TLS verification bypass patterns, WebView settings, SQL concatenation, weak hashes, backup/exported-component configuration, and sensitive logging. The source remains on-device; analysis is capped at 500,000 characters and 200 findings per file. The same screen exposes the rule explanations, defensive guidance, and three local lab examples. Lab code is displayed for review only and is never executed.

These are lightweight pattern-based checks that can produce false positives and miss issues. They do not replace Semgrep, CodeQL, dependency advisory databases, a full-project server scan, or human review. No external scanner or new library has been added to the Android build. The current Android app targets API 36 and has a minimum API level of 26; compilation on the API 36 SDK checks Android 14 compatibility at build time, but no Android 14 device/emulator runtime test is available in this environment.

## Onadja brand assets and Android launch

The supplied complete Onadja logo and wolf portrait are included as optimized 900×900 PNG resources: `onadja_logo.png` (518,369 bytes) and `onadja_wolf.png` (1,061,434 bytes). The logo appears on the authentication and dashboard screens and is used in adaptive and density-specific launcher icons. A native Android 12+ splash theme is followed by a lightweight ~3.9-second native animation: wolf fade/scale reveal, eye glow overlay, green energy sweep, brand text, and loading indicator before the existing app screen opens. This animation uses the supplied still portrait; it does not animate a realistic howl or mouth movement and makes no audio playback.

The Android build and tests pass on the API 36 toolchain (Android 14 / API 34 compatibility target included at compile time). No Android 14 device or emulator was available for an on-device launch/UI test. Release artifacts remain unsigned until the documented signing secrets are added.

## Scope and security notes

This is a functional starter platform, not a production security certification. It does not yet include GitHub OAuth/import, hosted multi-agent or generative AI, dynamic testing, remote advisory feeds, or encrypted storage for project data. Android login tokens are encrypted locally with Android Keystore. No Firebase configuration, AI provider credentials, or signing secrets are present in the repository; none are fabricated. The supplied wolf artwork and Onadja logo are integrated in Android resources. The Android client includes a bounded, lightweight offline pattern scanner; the shared API also provides its own local rule-based analyzer. Do not expose the development server directly to the internet. Production use requires HTTPS, hardened deployment, backup/retention controls, rate limiting, operational monitoring, and an independently reviewed threat model.
