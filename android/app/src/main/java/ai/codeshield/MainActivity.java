package ai.codeshield;

import android.app.Activity;
import android.content.Intent;
import android.graphics.Color;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.net.ConnectException;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import javax.net.ssl.SSLHandshakeException;

public final class MainActivity extends Activity {
    private static final int PICK_ZIP = 71;
    private static final int BG = Color.BLACK;
    private static final int PANEL = Color.rgb(16, 16, 16);
    private static final int TEXT = Color.WHITE;
    private static final int MUTED = Color.rgb(166, 166, 166);
    private static final int ACCENT = Color.rgb(57, 255, 20);
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private LinearLayout root;
    private String token;
    private String email;
    private boolean registerMode;
    private EditText emailInput;
    private EditText passwordInput;
    private EditText projectNameInput;
    private EditText pathInput;
    private EditText codeInput;
    private TextView statusText;
    private ProgressBar progressBar;
    private Button connectionButton;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        try {
            JSONObject storedSession = SessionStore.load(this);
            if (storedSession != null) {
                token = storedSession.getString("token");
                email = storedSession.getString("email");
                showDashboard();
                return;
            }
        } catch (Exception exception) {
            boolean cleared = SessionStore.clear(this);
            showAuth();
            statusText.setText(cleared
                    ? "La session chiffrée n’a pas pu être lue; reconnectez-vous."
                    : "La session n’a pas pu être lue ni supprimée du stockage local. Réessayez ou effacez les données de l’application.");
            return;
        }
        showAuth();
    }

    private LinearLayout newColumn() {
        LinearLayout column = new LinearLayout(this);
        column.setOrientation(LinearLayout.VERTICAL);
        column.setPadding(dp(22), dp(20), dp(22), dp(24));
        column.setBackgroundColor(BG);
        return column;
    }

    private TextView text(String value, int size, int color) {
        TextView view = new TextView(this);
        view.setText(value);
        view.setTextSize(size);
        view.setTextColor(color);
        view.setPadding(0, dp(5), 0, dp(5));
        return view;
    }

    private EditText input(String hint, boolean secret) {
        EditText field = new EditText(this);
        field.setSingleLine(!hint.equals("Collez votre code source ici"));
        field.setHint(hint);
        field.setTextColor(TEXT);
        field.setHintTextColor(MUTED);
        field.setTextSize(15);
        field.setPadding(dp(12), dp(10), dp(12), dp(10));
        field.setBackgroundColor(PANEL);
        if (secret) field.setInputType(129);
        return field;
    }

    private Button button(String label) {
        Button button = new Button(this);
        button.setText(label);
        button.setTextColor(Color.rgb(8, 33, 22));
        button.setBackgroundTintList(android.content.res.ColorStateList.valueOf(ACCENT));
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, -2);
        params.topMargin = dp(12);
        button.setLayoutParams(params);
        return button;
    }

    private void showAuth() {
        root = newColumn();
        root.setGravity(Gravity.CENTER_VERTICAL);
        ScrollView scroll = new ScrollView(this);
        LinearLayout card = newColumn();
        card.setBackgroundColor(PANEL);
        ImageView logo = new ImageView(this);
        logo.setImageResource(R.drawable.onadja_logo);
        logo.setContentDescription("Logo Onadja production.BF : loup vert et signature");
        logo.setScaleType(ImageView.ScaleType.FIT_CENTER);
        LinearLayout.LayoutParams logoParams = new LinearLayout.LayoutParams(-1, dp(178));
        logoParams.bottomMargin = dp(8);
        card.addView(logo, logoParams);
        TextView brand = text("CodeShield AI", 20, ACCENT);
        brand.setGravity(Gravity.CENTER);
        card.addView(brand);
        card.addView(text("SÉCURITÉ DU CODE · EN LOCAL", 11, ACCENT));
        card.addView(text(registerMode ? "Créez votre espace." : "Protégez votre code.", 28, TEXT));
        card.addView(text("Analysez vos projets et examinez chaque résultat avant d’agir.", 15, MUTED));
        emailInput = input("Adresse e-mail", false);
        emailInput.setInputType(33);
        passwordInput = input("Mot de passe · 12 caractères minimum", true);
        card.addView(emailInput);
        card.addView(passwordInput);
        Button submit = button(registerMode ? "Créer mon compte" : "Se connecter");
        card.addView(submit);
        connectionButton = button("Tester la connexion à l’API");
        card.addView(connectionButton);
        card.addView(text("Serveur configuré : " + BuildConfig.API_BASE_URL, 12, MUTED));
        Button toggle = new Button(this);
        toggle.setText(registerMode ? "J’ai déjà un compte" : "Créer un compte");
        toggle.setTextColor(ACCENT);
        toggle.setBackgroundColor(Color.TRANSPARENT);
        card.addView(toggle);
        statusText = text("Les sources importées ne sont pas exécutées.", 13, MUTED);
        card.addView(statusText);
        scroll.addView(card);
        root.addView(scroll);
        setContentView(root);
        submit.setOnClickListener(v -> authenticate());
        connectionButton.setOnClickListener(v -> testBackendConnection());
        toggle.setOnClickListener(v -> {
            registerMode = !registerMode;
            showAuth();
        });
    }

    private void authenticate() {
        String mail = emailInput.getText().toString().trim();
        String password = passwordInput.getText().toString();
        JSONObject body = new JSONObject();
        try {
            body.put("email", mail);
            body.put("password", password);
        } catch (Exception exception) {
            showError(exception);
            return;
        }
        statusText.setText("Connexion sécurisée…");
        worker.execute(() -> {
            try {
                JSONObject result = api("/api/auth/" + (registerMode ? "register" : "login"), "POST", body.toString(), null);
                String newToken = result.getString("token");
                String newEmail = result.getString("email");
                SessionStore.save(this, newToken, newEmail);
                token = newToken;
                email = newEmail;
                runOnUiThread(this::showDashboard);
            } catch (Exception ex) {
                showError(ex);
            }
        });
    }

    private void showDashboard() {
        root = newColumn();
        ScrollView scroll = new ScrollView(this);
        LinearLayout content = newColumn();
        LinearLayout brandRow = new LinearLayout(this);
        brandRow.setOrientation(LinearLayout.HORIZONTAL);
        brandRow.setGravity(Gravity.CENTER_VERTICAL);
        ImageView logo = new ImageView(this);
        logo.setImageResource(R.drawable.onadja_logo);
        logo.setContentDescription("Logo Onadja production.BF");
        logo.setScaleType(ImageView.ScaleType.FIT_CENTER);
        brandRow.addView(logo, new LinearLayout.LayoutParams(dp(82), dp(82)));
        LinearLayout brandText = new LinearLayout(this);
        brandText.setOrientation(LinearLayout.VERTICAL);
        TextView appName = text("CodeShield AI", 20, ACCENT);
        appName.setTypeface(appName.getTypeface(), android.graphics.Typeface.BOLD);
        brandText.addView(appName);
        brandText.addView(text("Onadja production.BF", 11, MUTED));
        brandRow.addView(brandText);
        content.addView(brandRow);
        content.addView(text("Bonjour, " + email, 16, MUTED));
        content.addView(text("Analyser un projet", 25, TEXT));
        Button securityCenter = button("Centre de sécurité · analyse hors ligne, règles et laboratoires");
        content.addView(securityCenter);
        securityCenter.setOnClickListener(v -> startActivity(new Intent(this, SecurityCenterActivity.class)));
        Button wifiScanner = button("WIFI REAL CODE · Scanner les réseaux proches");
        content.addView(wifiScanner);
        wifiScanner.setOnClickListener(v -> startActivity(new Intent(this, WifiRealActivity.class)));
        projectNameInput = input("Nom du projet", false);
        content.addView(projectNameInput);
        Button zip = button("Importer une archive ZIP");
        content.addView(zip);
        zip.setOnClickListener(v -> {
            Intent intent = new Intent(Intent.ACTION_GET_CONTENT);
            intent.setType("application/zip");
            intent.addCategory(Intent.CATEGORY_OPENABLE);
            startActivityForResult(intent, PICK_ZIP);
        });
        content.addView(text("Ou coller un fichier source", 17, TEXT));
        pathInput = input("Nom du fichier, ex. main.py", false);
        pathInput.setText("main.py");
        content.addView(pathInput);
        codeInput = input("Collez votre code source ici", false);
        codeInput.setSingleLine(false);
        codeInput.setMinLines(6);
        codeInput.setGravity(Gravity.TOP | Gravity.START);
        content.addView(codeInput);
        Button analyze = button("Analyser le code collé");
        content.addView(analyze);
        progressBar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        progressBar.setVisibility(View.GONE);
        content.addView(progressBar);
        statusText = text("Règles locales · aucun code exécuté", 13, MUTED);
        content.addView(statusText);
        Button refresh = button("Actualiser mes projets");
        content.addView(refresh);
        refresh.setOnClickListener(v -> loadProjects());
        Button logout = new Button(this);
        logout.setText("Déconnexion");
        logout.setTextColor(MUTED);
        logout.setBackgroundColor(Color.TRANSPARENT);
        content.addView(logout);
        logout.setOnClickListener(v -> {
            worker.execute(() -> {
                try {
                    if (token != null) api("/api/auth/logout", "POST", "{}", token);
                } catch (Exception exception) {
                    runOnUiThread(() -> Toast.makeText(this, "Déconnexion locale; le serveur n’a pas confirmé la révocation.", Toast.LENGTH_LONG).show());
                } finally {
                    token = null;
                    email = null;
                    boolean cleared = SessionStore.clear(this);
                    runOnUiThread(() -> {
                        showAuth();
                        if (!cleared) {
                            statusText.setText("Impossible d’effacer la session chiffrée locale.");
                        }
                    });
                }
            });
        });
        scroll.addView(content);
        root.addView(scroll);
        setContentView(root);
        analyze.setOnClickListener(v -> analyzePastedCode());
        loadProjects();
    }

    private void testBackendConnection() {
        connectionButton.setEnabled(false);
        statusText.setText("Vérification de " + BuildConfig.API_BASE_URL + "…");
        worker.execute(() -> {
            try {
                JSONObject health = api("/api/health", "GET", null, null);
                String result = "API joignable · " + health.optString("service") + " · état " + health.optString("status");
                runOnUiThread(() -> statusText.setText(result));
            } catch (Exception exception) {
                String result = connectionFailureMessage(exception);
                runOnUiThread(() -> statusText.setText(result));
            } finally {
                runOnUiThread(() -> connectionButton.setEnabled(true));
            }
        });
    }

    private String connectionFailureMessage(Exception exception) {
        String host = Uri.parse(BuildConfig.API_BASE_URL).getHost();
        if (exception instanceof UnknownHostException) {
            return "Nom d’hôte introuvable. Vérifiez l’URL du backend configurée : " + BuildConfig.API_BASE_URL;
        }
        if (exception instanceof ConnectException) {
            if ("10.10.2.2".equals(host)) {
                return "10.10.2.2 n’est pas l’alias Android Emulator. Utilisez 10.0.2.2 pour l’émulateur; pour un téléphone physique, utilisez l’IP LAN du serveur et démarrez l’API sur une interface joignable.";
            }
            if ("10.0.2.2".equals(host)) {
                return "10.0.2.2 est réservé à l’émulateur Android. Sur téléphone physique, configurez l’adresse IP LAN du serveur; celui-ci doit écouter sur cette interface.";
            }
            if ("localhost".equalsIgnoreCase(host) || "127.0.0.1".equals(host)) {
                return "Cette adresse désigne l’appareil lui-même. Pour l’émulateur utilisez 10.0.2.2; pour un téléphone, configurez l’IP LAN du serveur ou une URL HTTPS distante.";
            }
            return "Connexion refusée à " + BuildConfig.API_BASE_URL + ". Vérifiez que le backend écoute sur le port configuré et que le pare-feu autorise la connexion.";
        }
        if (exception instanceof SocketTimeoutException) {
            return "Délai de connexion dépassé. Vérifiez le réseau, le port du backend et les règles de pare-feu.";
        }
        if (exception instanceof SSLHandshakeException) {
            return "Échec de la négociation HTTPS. Vérifiez le certificat TLS et l’URL du backend.";
        }
        String detail = exception.getMessage();
        if (detail != null && detail.toLowerCase(java.util.Locale.ROOT).contains("cleartext")) {
            return "HTTP en clair bloqué. Cette configuration de développement autorise HTTP uniquement en build Debug; les builds Release doivent utiliser HTTPS.";
        }
        String device = Build.FINGERPRINT != null && Build.FINGERPRINT.startsWith("generic")
                ? "émulateur"
                : "appareil physique";
        return "Échec du test API depuis l’" + device + " : "
                + (detail == null ? exception.getClass().getSimpleName() : detail);
    }

    private void loadProjects() {
        worker.execute(() -> {
            try {
                JSONObject response = api("/api/projects", "GET", null, token);
                JSONArray projects = response.getJSONArray("projects");
                StringBuilder summary = new StringBuilder("Projets récents\n");
                for (int i = 0; i < projects.length(); i++) {
                    JSONObject project = projects.getJSONObject(i);
                    summary.append("\n• ").append(project.getString("name"))
                            .append(" · ").append(project.getInt("fileCount")).append(" fichier(s)");
                    if (!project.isNull("lastScan")) {
                        JSONObject scan = project.getJSONObject("lastScan");
                        summary.append(" · ").append(scan.getString("status"))
                                .append(" · ").append(scan.getJSONArray("findings").length()).append(" résultat(s)");
                    }
                }
                String text = summary.toString();
                runOnUiThread(() -> statusText.setText(text));
            } catch (Exception ex) {
                showError(ex);
            }
        });
    }

    private void analyzePastedCode() {
        String name = projectNameInput.getText().toString().trim();
        String path = pathInput.getText().toString().trim();
        String source = codeInput.getText().toString();
        if (name.isEmpty() || path.isEmpty() || source.trim().isEmpty()) {
            statusText.setText("Indiquez un projet, un nom de fichier et du code.");
            return;
        }
        worker.execute(() -> {
            try {
                JSONObject file = new JSONObject().put("path", path).put("content", source);
                JSONObject request = new JSONObject().put("name", name).put("files", new JSONArray().put(file));
                JSONObject response = api("/api/projects", "POST", request.toString(), token);
                pollScan(response.getString("scanId"));
            } catch (Exception ex) {
                showError(ex);
            }
        });
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != PICK_ZIP || resultCode != RESULT_OK || data == null || data.getData() == null) return;
        Uri uri = data.getData();
        String name = projectNameInput.getText().toString().trim();
        if (name.isEmpty()) {
            statusText.setText("Indiquez le nom du projet avant de choisir le ZIP.");
            return;
        }
        worker.execute(() -> {
            try (InputStream input = getContentResolver().openInputStream(uri);
                 ByteArrayOutputStream bytes = new ByteArrayOutputStream()) {
                if (input == null) throw new IllegalStateException("Impossible de lire l’archive.");
                byte[] buffer = new byte[8192];
                int count;
                while ((count = input.read(buffer)) != -1) {
                    if (bytes.size() + count > 30 * 1024 * 1024) throw new IllegalArgumentException("L’archive dépasse 30 Mo.");
                    bytes.write(buffer, 0, count);
                }
                String encodedName = URLEncoder.encode(name, StandardCharsets.UTF_8.name());
                JSONObject response = apiBytes("/api/import/zip?name=" + encodedName, bytes.toByteArray());
                pollScan(response.getString("scanId"));
            } catch (Exception ex) {
                showError(ex);
            }
        });
    }

    private void pollScan(String scanId) throws Exception {
        runOnUiThread(() -> {
            progressBar.setVisibility(View.VISIBLE);
            progressBar.setProgress(0);
            statusText.setText("Analyse en cours…");
        });
        for (int i = 0; i < 240; i++) {
            JSONObject response = api("/api/scans/" + scanId, "GET", null, token).getJSONObject("scan");
            int progress = response.getInt("progress");
            JSONArray findings = response.getJSONArray("findings");
            runOnUiThread(() -> {
                progressBar.setProgress(progress);
                statusText.setText(formatFindings(response.optString("status"), findings));
            });
            String state = response.getString("status");
            if (state.equals("completed") || state.equals("failed")) {
                runOnUiThread(() -> Toast.makeText(this, state.equals("completed") ? "Analyse terminée" : "Analyse interrompue", Toast.LENGTH_SHORT).show());
                return;
            }
            Thread.sleep(700);
        }
        throw new IllegalStateException("L’analyse dépasse le délai d’attente. Actualisez vos projets pour vérifier son état.");
    }

    private String formatFindings(String state, JSONArray findings) {
        StringBuilder result = new StringBuilder(state.equals("completed") ? "Analyse terminée\n" : "Analyse en cours\n");
        if (findings.length() == 0) result.append("Aucune correspondance de règle pour les fichiers traités. Cela ne garantit pas l’absence de vulnérabilité.");
        for (int i = 0; i < findings.length(); i++) {
            JSONObject item = findings.optJSONObject(i);
            if (item == null) continue;
            result.append("\n\n[").append(item.optString("severity")).append("] ")
                    .append(item.optString("title")).append("\n")
                    .append(item.optString("file")).append(":").append(item.optInt("line")).append("\n")
                    .append(item.optString("explanation")).append("\nPiste : ")
                    .append(item.optString("recommendation"));
        }
        return result.toString();
    }

    private JSONObject api(String path, String method, String body, String bearer) throws Exception {
        HttpURLConnection connection = open(path, method, bearer);
        if (body != null) {
            connection.setDoOutput(true);
            connection.setRequestProperty("Content-Type", "application/json; charset=utf-8");
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            connection.setFixedLengthStreamingMode(bytes.length);
            connection.getOutputStream().write(bytes);
        }
        return response(connection);
    }

    private JSONObject apiBytes(String path, byte[] body) throws Exception {
        HttpURLConnection connection = open(path, "POST", token);
        connection.setDoOutput(true);
        connection.setRequestProperty("Content-Type", "application/zip");
        connection.setFixedLengthStreamingMode(body.length);
        connection.getOutputStream().write(body);
        return response(connection);
    }

    private HttpURLConnection open(String path, String method, String bearer) throws Exception {
        HttpURLConnection connection = (HttpURLConnection) new URL(BuildConfig.API_BASE_URL + path).openConnection();
        connection.setRequestMethod(method);
        connection.setConnectTimeout(10_000);
        connection.setReadTimeout(20_000);
        if (bearer != null) connection.setRequestProperty("Authorization", "Bearer " + bearer);
        return connection;
    }

    private JSONObject response(HttpURLConnection connection) throws Exception {
        int status = connection.getResponseCode();
        InputStream input = status >= 400 ? connection.getErrorStream() : connection.getInputStream();
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        if (input != null) {
            byte[] buffer = new byte[8192];
            int count;
            while ((count = input.read(buffer)) != -1) output.write(buffer, 0, count);
            input.close();
        }
        connection.disconnect();
        JSONObject data = new JSONObject(output.toString(StandardCharsets.UTF_8.name()));
        if (status < 200 || status >= 300) throw new IllegalStateException(data.optString("error", "Erreur HTTP " + status));
        return data;
    }

    private void showError(Exception exception) {
        String message = exception.getMessage() == null ? "Erreur de connexion à l’API." : exception.getMessage();
        runOnUiThread(() -> {
            if (statusText != null) statusText.setText(message);
            Toast.makeText(this, message, Toast.LENGTH_LONG).show();
        });
    }

    private int dp(int value) {
        return (int) TypedValue.applyDimension(
                TypedValue.COMPLEX_UNIT_DIP,
                value,
                getResources().getDisplayMetrics()
        );
    }

    @Override
    protected void onDestroy() {
        worker.shutdownNow();
        super.onDestroy();
    }
}
