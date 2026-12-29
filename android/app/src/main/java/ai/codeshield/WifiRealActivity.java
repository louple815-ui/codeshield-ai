package ai.codeshield;

import android.Manifest;
import android.app.Activity;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.location.LocationManager;
import android.net.wifi.ScanResult;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.provider.Settings;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;

public final class WifiRealActivity extends Activity {
    private static final int REQUEST_WIFI_PERMISSIONS = 810;
    private static final int BG = Color.rgb(11, 16, 23);
    private static final int PANEL = Color.rgb(17, 25, 35);
    private static final int TEXT = Color.rgb(234, 240, 246);
    private static final int MUTED = Color.rgb(145, 160, 176);
    private static final int ACCENT = Color.rgb(101, 228, 181);
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final List<WifiSecurityChecks.AccessPoint> accessPoints = new ArrayList<>();
    private WifiManager wifiManager;
    private LinearLayout resultsContainer;
    private TextView statusView;
    private EditText searchInput;
    private TextView codeSourceView;
    private boolean receiverRegistered;
    private boolean scanPending;
    private boolean scanUpdated;

    private final BroadcastReceiver scanReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            if (!scanPending || intent == null) return;
            scanPending = false;
            handler.removeCallbacks(scanTimeout);
            scanUpdated = intent.getBooleanExtra(WifiManager.EXTRA_RESULTS_UPDATED, false);
            displaySystemResults(scanUpdated);
        }
    };

    private final Runnable scanTimeout = () -> {
        if (!scanPending) return;
        scanPending = false;
        displaySystemResults(false);
        statusView.setText("Délai dépassé : résultats Android éventuellement en cache, sans actualisation confirmée.");
    };

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        wifiManager = (WifiManager) getApplicationContext().getSystemService(Context.WIFI_SERVICE);
        buildScreen();
    }

    @Override
    protected void onStart() {
        super.onStart();
        if (!receiverRegistered) {
            IntentFilter filter = new IntentFilter(WifiManager.SCAN_RESULTS_AVAILABLE_ACTION);
            if (Build.VERSION.SDK_INT >= 33) {
                registerReceiver(scanReceiver, filter, Context.RECEIVER_NOT_EXPORTED);
            } else {
                registerReceiver(scanReceiver, filter);
            }
            receiverRegistered = true;
        }
    }

    @Override
    protected void onStop() {
        if (receiverRegistered) {
            unregisterReceiver(scanReceiver);
            receiverRegistered = false;
        }
        handler.removeCallbacks(scanTimeout);
        scanPending = false;
        super.onStop();
    }

    private void buildScreen() {
        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setBackgroundColor(BG);

        ScrollView scroll = new ScrollView(this);
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(20), dp(18), dp(20), dp(28));

        Button back = new Button(this);
        back.setText("←  Retour");
        back.setTextColor(ACCENT);
        back.setBackgroundColor(android.graphics.Color.TRANSPARENT);
        content.addView(back, new LinearLayout.LayoutParams(-2, -2));
        back.setOnClickListener(v -> finish());

        content.addView(text("WIFI REAL CODE", 26, ACCENT));
        content.addView(text(
                "Lecture passive des résultats Wi‑Fi communiqués par Android. Aucun mot de passe n’est recherché, aucun réseau ne reçoit de tentative de connexion.",
                14, MUTED));
        content.addView(text(
                "Les permissions Wi‑Fi/Localisation servent uniquement à lire les résultats système. Les informations de proximité restent sur l’appareil et ne sont pas envoyées à l’API.",
                12, MUTED));

        searchInput = input("Rechercher un SSID réellement détecté");
        content.addView(searchInput);
        Button scanButton = button("Scanner les réseaux à proximité");
        content.addView(scanButton);
        scanButton.setOnClickListener(v -> requestScan());

        Button locationButton = button("Ouvrir les réglages de localisation");
        locationButton.setTextColor(TEXT);
        locationButton.setBackgroundTintList(android.content.res.ColorStateList.valueOf(PANEL));
        content.addView(locationButton);
        locationButton.setOnClickListener(v -> startActivity(new Intent(Settings.ACTION_LOCATION_SOURCE_SETTINGS)));

        statusView = text("Aucun scan lancé. Aucun réseau n’est simulé.", 14, MUTED);
        content.addView(statusView);
        content.addView(text("Contrôles utilisés", 18, TEXT));
        content.addView(text(
                "Les constats sont des règles statiques appliquées aux capacités annoncées par Android. La déduction de protection n’est pas une vérification du routeur.",
                13, MUTED));
        Button sourceButton = button("Afficher le code source des contrôles");
        sourceButton.setTextColor(ACCENT);
        sourceButton.setBackgroundTintList(android.content.res.ColorStateList.valueOf(PANEL));
        content.addView(sourceButton);
        codeSourceView = text("", 11, TEXT);
        codeSourceView.setTypeface(android.graphics.Typeface.MONOSPACE);
        codeSourceView.setBackgroundColor(PANEL);
        codeSourceView.setPadding(dp(12), dp(12), dp(12), dp(12));
        codeSourceView.setVisibility(View.GONE);
        content.addView(codeSourceView);
        sourceButton.setOnClickListener(v -> toggleCodeSource());

        content.addView(text("Réseaux détectés", 18, TEXT));
        resultsContainer = new LinearLayout(this);
        resultsContainer.setOrientation(LinearLayout.VERTICAL);
        content.addView(resultsContainer);

        searchInput.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) { renderResults(); }
            @Override public void afterTextChanged(Editable s) {}
        });

        scroll.addView(content);
        page.addView(scroll);
        setContentView(page);
    }

    private void requestScan() {
        if (!getPackageManager().hasSystemFeature(PackageManager.FEATURE_WIFI) || wifiManager == null) {
            statusView.setText("Indisponible : cet appareil ne fournit pas de service Wi‑Fi Android.");
            return;
        }
        List<String> missing = new ArrayList<>();
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.NEARBY_WIFI_DEVICES) != PackageManager.PERMISSION_GRANTED) {
            missing.add(Manifest.permission.NEARBY_WIFI_DEVICES);
        }
        String locationPermission = Build.VERSION.SDK_INT >= 29
                ? Manifest.permission.ACCESS_FINE_LOCATION
                : Manifest.permission.ACCESS_COARSE_LOCATION;
        if (checkSelfPermission(locationPermission) != PackageManager.PERMISSION_GRANTED) {
            missing.add(locationPermission);
        }
        if (!missing.isEmpty()) {
            requestPermissions(missing.toArray(new String[0]), REQUEST_WIFI_PERMISSIONS);
            return;
        }
        if (!isLocationEnabled()) {
            statusView.setText("Activez les services de localisation système pour autoriser Android à fournir les résultats de scan.");
            return;
        }
        if (!wifiManager.isWifiEnabled()) {
            statusView.setText("Le Wi‑Fi est désactivé. Activez-le vous-même dans les réglages, puis relancez le scan.");
            return;
        }
        try {
            scanPending = wifiManager.startScan();
            if (!scanPending) {
                displaySystemResults(false);
                statusView.setText("Android n’a pas confirmé un nouveau scan (limitation ou délai système). Résultats affichés uniquement s’ils existent dans son cache.");
                return;
            }
            statusView.setText("Demande de scan transmise à Android. En attente des résultats système…");
            handler.postDelayed(scanTimeout, 15_000);
        } catch (SecurityException exception) {
            statusView.setText("Android a refusé le scan. Vérifiez les autorisations Wi‑Fi et localisation dans les réglages de l’application.");
        }
    }

    private boolean isLocationEnabled() {
        LocationManager locationManager = (LocationManager) getSystemService(Context.LOCATION_SERVICE);
        if (locationManager == null) return false;
        if (Build.VERSION.SDK_INT >= 28) return locationManager.isLocationEnabled();
        try {
            return locationManager.isProviderEnabled(LocationManager.GPS_PROVIDER)
                    || locationManager.isProviderEnabled(LocationManager.NETWORK_PROVIDER);
        } catch (Exception exception) {
            return false;
        }
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode != REQUEST_WIFI_PERMISSIONS) return;
        if (grantResults.length == 0) {
            statusView.setText("Autorisation non accordée : aucun scan n’a été lancé.");
            return;
        }
        for (int result : grantResults) {
            if (result != PackageManager.PERMISSION_GRANTED) {
                statusView.setText("Autorisation refusée : Android ne permet pas de lire les résultats Wi‑Fi sans les permissions requises.");
                return;
            }
        }
        requestScan();
    }

    private void displaySystemResults(boolean updated) {
        try {
            List<ScanResult> systemResults = wifiManager.getScanResults();
            accessPoints.clear();
            if (systemResults == null) systemResults = new ArrayList<>();
            for (ScanResult result : systemResults) {
                long observedAt = 0;
                if (result.timestamp > 0) {
                    long ageMs = SystemClock.elapsedRealtime() - result.timestamp / 1000L;
                    if (ageMs >= 0) observedAt = System.currentTimeMillis() - ageMs;
                }
                accessPoints.add(new WifiSecurityChecks.AccessPoint(
                        result.SSID,
                        result.BSSID,
                        result.frequency,
                        result.level,
                        observedAt,
                        result.capabilities
                ));
            }
            scanUpdated = updated;
            String readAt = formatTime(System.currentTimeMillis());
            statusView.setText(updated
                    ? "État : résultats actualisés transmis par Android · " + accessPoints.size() + " réseau(x) · lecture " + readAt + "."
                    : "État : résultats Android non actualisés ou en cache · lecture " + readAt + " · l’âge réel de chaque observation est affiché.");
            renderResults();
        } catch (SecurityException exception) {
            statusView.setText("Indisponible : Android a masqué les résultats. Accordez l’autorisation de localisation et réessayez.");
        }
    }

    private void renderResults() {
        if (resultsContainer == null) return;
        resultsContainer.removeAllViews();
        String query = searchInput == null ? "" : searchInput.getText().toString().trim().toLowerCase(Locale.ROOT);
        int shown = 0;
        for (WifiSecurityChecks.AccessPoint point : accessPoints) {
            if (!query.isEmpty() && (point.ssid == null || !point.ssid.toLowerCase(Locale.ROOT).contains(query))) continue;
            shown++;
            LinearLayout card = new LinearLayout(this);
            card.setOrientation(LinearLayout.VERTICAL);
            card.setPadding(dp(13), dp(11), dp(13), dp(11));
            card.setBackgroundColor(PANEL);
            LinearLayout.LayoutParams cardParams = new LinearLayout.LayoutParams(-1, -2);
            cardParams.topMargin = dp(9);
            resultsContainer.addView(card, cardParams);

            card.addView(text("SSID · " + available(point.ssid), 17, TEXT));
            card.addView(text("BSSID / MAC du point d’accès · " + available(point.bssid), 12, MUTED));
            int channel = WifiSecurityChecks.channelFromFrequency(point.frequencyMhz);
            card.addView(text("Fréquence · " + (point.frequencyMhz > 0 ? point.frequencyMhz + " MHz" : "Indisponible"), 12, MUTED));
            card.addView(text("Canal · " + (channel >= 0 ? channel + " (calculé depuis la fréquence)" : "Indisponible"), 12, MUTED));
            card.addView(text("Signal · " + (point.signalDbm < 0 ? point.signalDbm + " dBm" : "Indisponible"), 12, MUTED));
            card.addView(text("Protection annoncée · " + point.security + " (déduite des capacités Android)", 12, TEXT));
            card.addView(text("État · " + (scanUpdated ? "détecté lors du scan actualisé" : "détecté dans les résultats Android, actualisation non confirmée"), 11, MUTED));
            card.addView(text("Observation Android · " + (point.observedAtMillis > 0 ? formatTime(point.observedAtMillis) : "Indisponible"), 11, MUTED));
            for (String recommendation : WifiSecurityChecks.recommendations(point)) {
                card.addView(text("Contrôle · " + recommendation, 12, ACCENT));
            }
        }
        if (shown == 0) {
            String message = accessPoints.isEmpty()
                    ? "Aucun résultat fourni par Android. Cela ne prouve pas qu’il n’y a aucun réseau à proximité."
                    : "Aucun SSID détecté ne correspond à cette recherche.";
            resultsContainer.addView(text(message, 13, MUTED));
        }
    }

    private void toggleCodeSource() {
        if (codeSourceView.getVisibility() == View.VISIBLE) {
            codeSourceView.setVisibility(View.GONE);
            return;
        }
        try (java.io.InputStream input = getAssets().open("WifiSecurityChecks.java");
             java.io.ByteArrayOutputStream output = new java.io.ByteArrayOutputStream()) {
            byte[] buffer = new byte[4096];
            int count;
            while ((count = input.read(buffer)) != -1) output.write(buffer, 0, count);
            codeSourceView.setText(output.toString("UTF-8"));
            codeSourceView.setVisibility(View.VISIBLE);
        } catch (Exception exception) {
            codeSourceView.setText("Le code source des contrôles n’est pas disponible dans cette compilation.");
            codeSourceView.setVisibility(View.VISIBLE);
        }
    }

    private String formatTime(long millis) {
        return new SimpleDateFormat("dd/MM/yyyy HH:mm:ss", Locale.FRANCE).format(new Date(millis));
    }

    private String available(String value) {
        return value == null ? "Indisponible" : value;
    }

    private TextView text(String value, int size, int color) {
        TextView view = new TextView(this);
        view.setText(value);
        view.setTextSize(size);
        view.setTextColor(color);
        view.setPadding(0, dp(5), 0, dp(5));
        return view;
    }

    private EditText input(String hint) {
        EditText field = new EditText(this);
        field.setSingleLine(true);
        field.setHint(hint);
        field.setTextColor(TEXT);
        field.setHintTextColor(MUTED);
        field.setTextSize(14);
        field.setPadding(dp(12), dp(8), dp(12), dp(8));
        field.setBackgroundColor(PANEL);
        return field;
    }

    private Button button(String label) {
        Button button = new Button(this);
        button.setText(label);
        button.setTextColor(Color.rgb(8, 33, 22));
        button.setBackgroundTintList(android.content.res.ColorStateList.valueOf(ACCENT));
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, -2);
        params.topMargin = dp(9);
        button.setLayoutParams(params);
        return button;
    }

    private int dp(int value) {
        return (int) (value * getResources().getDisplayMetrics().density + 0.5f);
    }

}
