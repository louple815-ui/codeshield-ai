package ai.codeshield;

import android.app.Activity;
import android.content.Intent;
import android.graphics.Color;
import android.net.Uri;
import android.os.Bundle;
import android.view.Gravity;
import android.view.animation.AlphaAnimation;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public final class SecurityCenterActivity extends Activity {
    private static final int PICK_SOURCE = 720;
    private static final int BG = Color.rgb(0, 0, 0);
    private static final int PANEL = Color.rgb(16, 16, 16);
    private static final int TEXT = Color.WHITE;
    private static final int MUTED = Color.rgb(166, 166, 166);
    private static final int ACCENT = Color.rgb(57, 255, 20);
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private LinearLayout content;
    private EditText sourceInput;
    private EditText pathInput;
    private TextView resultView;
    private String selectedSection = "analyser";

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        buildShell();
        showSection(selectedSection);
    }

    private void buildShell() {
        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setBackgroundColor(BG);

        ScrollView scroll = new ScrollView(this);
        content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(20), dp(18), dp(20), dp(28));

        Button back = secondaryButton("←  Retour");
        content.addView(back, new LinearLayout.LayoutParams(-2, -2));
        back.setOnClickListener(v -> finish());
        TextView heading = text("Centre de sécurité hors ligne", 25, ACCENT);
        content.addView(heading);
        TextView status = text("Règles locales · aucun code n’est envoyé ni exécuté", 12, MUTED);
        content.addView(status);
        AlphaAnimation pulse = new AlphaAnimation(0.7f, 1f);
        pulse.setDuration(1400);
        pulse.setRepeatMode(AlphaAnimation.REVERSE);
        pulse.setRepeatCount(AlphaAnimation.INFINITE);
        status.startAnimation(pulse);

        LinearLayout navigation = new LinearLayout(this);
        navigation.setOrientation(LinearLayout.HORIZONTAL);
        navigation.setGravity(Gravity.CENTER);
        addNavigationButton(navigation, "Analyser", "analyser");
        addNavigationButton(navigation, "Règles & guides", "guides");
        addNavigationButton(navigation, "Laboratoires", "labs");
        content.addView(navigation);

        scroll.addView(content);
        page.addView(scroll);
        setContentView(page);
    }

    private void addNavigationButton(LinearLayout navigation, String label, String section) {
        Button tab = new Button(this);
        tab.setText(label);
        tab.setTextSize(11);
        tab.setTextColor(ACCENT);
        tab.setBackgroundColor(Color.TRANSPARENT);
        navigation.addView(tab, new LinearLayout.LayoutParams(0, -2, 1));
        tab.setOnClickListener(v -> showSection(section));
    }

    private void showSection(String section) {
        selectedSection = section;
        while (content.getChildCount() > 4) content.removeViewAt(4);
        sourceInput = null;
        pathInput = null;
        resultView = null;
        if ("guides".equals(section)) showGuides();
        else if ("labs".equals(section)) showLabs();
        else showAnalyzer();
    }

    private void showAnalyzer() {
        content.addView(text("Analyseur statique embarqué", 20, TEXT));
        content.addView(text(
                "Analyse locale d’un extrait ou d’un fichier texte, sans connexion réseau. Cette bibliothèque ciblée Android fournit des pistes de revue, pas une preuve d’exploitabilité ni un remplacement de CodeQL/Semgrep.",
                13, MUTED));
        pathInput = input("Chemin ou nom de fichier");
        pathInput.setText("extrait.java");
        content.addView(pathInput);
        Button choose = secondaryButton("Choisir un fichier source texte");
        content.addView(choose);
        choose.setOnClickListener(v -> {
            Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            intent.addCategory(Intent.CATEGORY_OPENABLE);
            intent.setType("text/*");
            startActivityForResult(intent, PICK_SOURCE);
        });
        sourceInput = input("Collez ici le code à analyser");
        sourceInput.setSingleLine(false);
        sourceInput.setMinLines(9);
        sourceInput.setGravity(Gravity.TOP | Gravity.START);
        content.addView(sourceInput);
        Button analyze = primaryButton("Analyser sur cet appareil");
        content.addView(analyze);
        analyze.setOnClickListener(v -> analyzeSource());
        resultView = text("Limite : 500 000 caractères par fichier. Les correspondances doivent être vérifiées.", 13, MUTED);
        content.addView(resultView);
    }

    private void analyzeSource() {
        String source = sourceInput.getText().toString();
        String path = pathInput.getText().toString();
        if (source.trim().isEmpty()) {
            resultView.setText("Collez du code ou choisissez un fichier texte.");
            return;
        }
        if (source.length() > OfflineCodeAnalyzer.MAX_SOURCE_CHARS) {
            resultView.setText("Le fichier dépasse la limite hors ligne de 500 000 caractères.");
            return;
        }
        TextView target = resultView;
        target.setText("Analyse locale en cours…");
        worker.execute(() -> {
            try {
                List<OfflineCodeAnalyzer.Finding> findings = OfflineCodeAnalyzer.analyze(path, source);
                String report = formatFindings(findings);
                String completedReport = findings.size() == OfflineCodeAnalyzer.MAX_FINDINGS
                        ? report + "\n\nAu plus 200 résultats sont affichés; cette limite a peut-être été atteinte."
                        : report;
                runOnUiThread(() -> {
                    if (target != resultView) return;
                    target.setText(completedReport);
                });
            } catch (RuntimeException exception) {
                runOnUiThread(() -> {
                    if (target == resultView) target.setText("Analyse impossible : " + exception.getMessage());
                });
            }
        });
    }

    private String formatFindings(List<OfflineCodeAnalyzer.Finding> findings) {
        if (findings.isEmpty()) {
            return "Aucune règle embarquée ne correspond à ce fichier. Cela ne garantit pas l’absence de vulnérabilité.";
        }
        StringBuilder report = new StringBuilder("Correspondances à vérifier · ")
                .append(findings.size()).append("\n");
        for (OfflineCodeAnalyzer.Finding finding : findings) {
            report.append("\n[").append(finding.rule.severity).append("] ")
                    .append(finding.rule.title).append("\n")
                    .append(finding.path).append(":").append(finding.line).append("\n")
                    .append("Règle · ").append(finding.rule.id).append("\n")
                    .append(finding.rule.explanation).append("\n")
                    .append("Correction · ").append(finding.rule.recommendation).append("\n")
                    .append("Extrait · ").append(finding.evidence).append("\n");
        }
        return report.toString();
    }

    private void showGuides() {
        content.addView(text("Bibliothèque embarquée", 20, TEXT));
        content.addView(text(
                OfflineCodeAnalyzer.rules().size() + " contrôles statiques consultables sans réseau. Les références indiquent des familles OWASP MASVS/MASTG; elles ne signifient pas une certification.",
                13, MUTED));
        for (OfflineCodeAnalyzer.Rule rule : OfflineCodeAnalyzer.rules()) {
            addCard(rule.severity + " · " + rule.title,
                    rule.explanation + "\n\nRecommandation\n" + rule.recommendation
                            + "\n\nRéférence de contrôle\n" + rule.reference);
        }
        content.addView(text("Mini-guides", 20, TEXT));
        addCard("Secrets côté mobile",
                "Une clé intégrée à un APK peut être extraite. Ne placez pas de secret serveur ou de clé privée dans l’application cliente. Révoquez une valeur exposée puis déplacez l’opération privilégiée vers un service serveur.");
        addCard("Transport réseau",
                "Utilisez HTTPS avec validation TLS standard. N’ajoutez pas de TrustManager ou HostnameVerifier permissif pour faire disparaître une erreur de certificat. Les versions Release de CodeShield bloquent le trafic HTTP en clair.");
        addCard("Revue des dépendances",
                "Inventoriez les dépendances directes et transitives, vérifiez l’origine et les avis de sécurité, épinglez des versions adaptées, puis mettez à jour et testez. L’application n’embarque pas de base distante d’avis de vulnérabilités.");
    }

    private void showLabs() {
        content.addView(text("Laboratoires défensifs", 20, TEXT));
        content.addView(text(
                "Exercices hors ligne sur des extraits pédagogiques locaux. Aucun service n’est contacté, aucun code n’est exécuté et aucun test d’intrusion n’est lancé.",
                13, MUTED));
        addLab(
                "1 · Secret intégré",
                "Repérez le risque d’une clé écrite dans le code et son emplacement. Règle attendue : android.secret.hardcoded. N’utilisez jamais une vraie clé dans l’exercice.",
                "String apiKey = \"EXAMPLE_ONLY_123456\";",
                "Supprimez la clé du client; révoquez toute clé réelle exposée et déplacez les opérations sensibles vers un serveur."
        );
        addLab(
                "2 · Requête SQLite",
                "Examinez la construction de requête et recherchez une concaténation. Règle attendue : android.sql.concatenation.",
                "Cursor c = db.rawQuery(\"SELECT * FROM users WHERE name=\" + name, null);",
                "Utilisez les paramètres liés de SQLite (par exemple selectionArgs) au lieu d’assembler la requête avec la valeur."
        );
        addLab(
                "3 · Configuration Android",
                "Repérez une configuration réseau trop permissive et une sauvegarde à revoir. Les résultats signalent des lignes à examiner, pas une vulnérabilité confirmée.",
                "<application android:usesCleartextTraffic=\"true\" android:allowBackup=\"true\" />",
                "Désactivez HTTP en clair dans la variante distribuée et définissez explicitement les règles de sauvegarde/exclusion des données."
        );
    }

    private void addLab(String title, String objective, String sample, String remediation) {
        addCard(title, "Objectif\n" + objective + "\n\nExtrait pédagogique (non exécuté)\n" + sample
                + "\n\nMesure de défense\n" + remediation);
        Button trySample = secondaryButton("Analyser cet extrait localement");
        content.addView(trySample);
        trySample.setOnClickListener(v -> {
            showSection("analyser");
            pathInput.setText(title.substring(4).toLowerCase(java.util.Locale.ROOT).replace(' ', '-') + ".txt");
            sourceInput.setText(sample);
            sourceInput.setSelection(sourceInput.length());
        });
    }

    private void addCard(String title, String description) {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(14), dp(12), dp(14), dp(12));
        card.setBackgroundColor(PANEL);
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, -2);
        params.topMargin = dp(10);
        content.addView(card, params);
        card.addView(text(title, 16, ACCENT));
        card.addView(text(description, 13, TEXT));
    }

    private Button primaryButton(String label) {
        Button button = new Button(this);
        button.setText(label);
        button.setTextColor(Color.rgb(0, 25, 0));
        button.setBackgroundTintList(android.content.res.ColorStateList.valueOf(ACCENT));
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, -2);
        params.topMargin = dp(10);
        button.setLayoutParams(params);
        return button;
    }

    private Button secondaryButton(String label) {
        Button button = new Button(this);
        button.setText(label);
        button.setTextColor(ACCENT);
        button.setBackgroundTintList(android.content.res.ColorStateList.valueOf(PANEL));
        return button;
    }

    private EditText input(String hint) {
        EditText field = new EditText(this);
        field.setSingleLine(true);
        field.setHint(hint);
        field.setTextColor(TEXT);
        field.setHintTextColor(MUTED);
        field.setTextSize(14);
        field.setPadding(dp(12), dp(9), dp(12), dp(9));
        field.setBackgroundColor(PANEL);
        return field;
    }

    private TextView text(String value, int size, int color) {
        TextView view = new TextView(this);
        view.setText(value);
        view.setTextSize(size);
        view.setTextColor(color);
        view.setPadding(0, dp(5), 0, dp(5));
        return view;
    }

    private void readSource(Uri uri) {
        EditText targetSource = sourceInput;
        EditText targetPath = pathInput;
        TextView targetResult = resultView;
        worker.execute(() -> {
            try (InputStream input = getContentResolver().openInputStream(uri);
                 ByteArrayOutputStream output = new ByteArrayOutputStream()) {
                if (input == null) throw new IllegalStateException("Le fichier ne peut pas être lu.");
                byte[] buffer = new byte[8192];
                int count;
                while ((count = input.read(buffer)) != -1) {
                    if (output.size() + count > OfflineCodeAnalyzer.MAX_SOURCE_CHARS * 4L) {
                        throw new IllegalArgumentException("Le fichier dépasse la limite de taille hors ligne.");
                    }
                    output.write(buffer, 0, count);
                }
                String source = new String(output.toByteArray(), StandardCharsets.UTF_8);
                if (source.length() > OfflineCodeAnalyzer.MAX_SOURCE_CHARS) {
                    throw new IllegalArgumentException("Le fichier dépasse 500 000 caractères.");
                }
                runOnUiThread(() -> {
                    if (targetSource != sourceInput) return;
                    targetSource.setText(source);
                    String name = uri.getLastPathSegment();
                    if (name != null) targetPath.setText(name);
                    targetResult.setText("Fichier chargé localement. Appuyez sur Analyser; son contenu ne sera pas envoyé.");
                });
            } catch (Exception exception) {
                String message = exception.getMessage() == null ? "Lecture impossible." : exception.getMessage();
                runOnUiThread(() -> Toast.makeText(this, message, Toast.LENGTH_LONG).show());
            }
        });
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == PICK_SOURCE && resultCode == RESULT_OK && data != null && data.getData() != null) {
            readSource(data.getData());
        }
    }

    @Override
    protected void onDestroy() {
        worker.shutdownNow();
        super.onDestroy();
    }

    private int dp(int value) {
        return (int) (value * getResources().getDisplayMetrics().density + 0.5f);
    }
}
