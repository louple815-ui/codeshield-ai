const $ = (selector) => document.querySelector(selector);
const authView = $("#auth-view");
const appView = $("#app-view");
const projectDialog = $("#project-dialog");
const scanDialog = $("#scan-dialog");
const authForm = $("#auth-form");
const themeKey = "codeshield-theme";
let token = sessionStorage.getItem("codeshield-token");
let email = sessionStorage.getItem("codeshield-email") || "";
let registerMode = false;
let sourceMode = "zip";
let zipFile = null;
let toastTimer;
let scanPollTimer;
let projects = [];

function toast(message) {
  const node = $("#toast");
  node.textContent = message;
  node.classList.add("visible");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => node.classList.remove("visible"), 2800);
}

async function request(path, options = {}) {
  const headers = new Headers(options.headers || {});
  if (token) headers.set("Authorization", `Bearer ${token}`);
  if (options.body && !(options.body instanceof Blob)) headers.set("Content-Type", "application/json");
  const response = await fetch(path, { ...options, headers });
  let data;
  try { data = await response.json(); } catch { data = {}; }
  if (!response.ok) throw new Error(data.error || `Erreur ${response.status}`);
  return data;
}

function setTheme() {
  const light = localStorage.getItem(themeKey) === "light";
  document.documentElement.dataset.theme = light ? "light" : "dark";
  $("#theme-label").textContent = light ? "clair" : "sombre";
  document.querySelector('meta[name="theme-color"]').content = light ? "#f4f7f8" : "#0b1017";
}

function showAuth() {
  authView.hidden = false;
  appView.hidden = true;
  $("#password").setAttribute("autocomplete", registerMode ? "new-password" : "current-password");
  $("#password").setAttribute("minlength", registerMode ? "12" : "1");
  $("#auth-title").textContent = registerMode ? "Créez votre espace." : "Protégez votre code.";
  $("#auth-description").textContent = registerMode
    ? "Un compte personnel pour garder vos projets et vos rapports."
    : "Analysez vos projets et examinez chaque résultat avant d’agir.";
  $("#auth-submit").innerHTML = registerMode ? "Créer mon compte <span>→</span>" : "Se connecter <span>→</span>";
  $("#switch-copy").textContent = registerMode ? "Vous avez déjà un compte ?" : "Pas encore de compte ?";
  $("#switch-auth").textContent = registerMode ? "Se connecter" : "Créer un compte";
}

function showApp() {
  authView.hidden = true;
  appView.hidden = false;
  $("#user-email").textContent = email;
  $("#user-initial").textContent = email.slice(0, 1).toUpperCase() || "C";
  refreshProjects();
}

authForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  $("#auth-error").hidden = true;
  const submit = $("#auth-submit");
  submit.disabled = true;
  try {
    const data = await request(`/api/auth/${registerMode ? "register" : "login"}`, {
      method: "POST",
      body: JSON.stringify({ email: $("#email").value, password: $("#password").value }),
    });
    token = data.token;
    email = data.email;
    sessionStorage.setItem("codeshield-token", token);
    sessionStorage.setItem("codeshield-email", email);
    showApp();
  } catch (error) {
    $("#auth-error").textContent = error.message;
    $("#auth-error").hidden = false;
  } finally { submit.disabled = false; }
});

$("#switch-auth").addEventListener("click", () => { registerMode = !registerMode; showAuth(); });
$("#logout").addEventListener("click", async () => {
  try { await request("/api/auth/logout", { method: "POST", body: "{}" }); } catch { /* local session is still cleared */ }
  sessionStorage.removeItem("codeshield-token");
  sessionStorage.removeItem("codeshield-email");
  token = null;
  showAuth();
});
$("#theme-toggle").addEventListener("click", () => {
  localStorage.setItem(themeKey, document.documentElement.dataset.theme === "light" ? "dark" : "light");
  setTheme();
});

function renderProjects() {
  const list = $("#project-list");
  $("#project-count").textContent = String(projects.length);
  $("#metric-projects").textContent = String(projects.length);
  const alerts = projects.reduce((sum, project) => sum + (project.lastScan?.findings?.filter((item) => item.severity !== "info").length || 0), 0);
  $("#metric-alerts").textContent = String(alerts);
  const dates = projects.map((project) => project.lastScan?.createdAt).filter(Boolean);
  $("#metric-last").textContent = dates.length ? new Date(Math.max(...dates) * 1000).toLocaleDateString("fr-FR", { day: "2-digit", month: "short" }) : "—";
  if (!projects.length) {
    list.innerHTML = '<div class="empty-state"><div class="empty-icon">⌘</div><strong>Aucun projet pour l’instant</strong><p>Importez une archive ZIP ou collez du code pour lancer votre première analyse.</p><button class="button button-secondary" id="empty-new-project">Ajouter un projet</button></div>';
    $("#empty-new-project").addEventListener("click", openProjectDialog);
    return;
  }
  list.replaceChildren(...projects.map((project) => {
    const row = document.createElement("article");
    row.className = "project-row";
    const info = document.createElement("div");
    const title = document.createElement("div");
    title.className = "project-name";
    title.textContent = project.name;
    const meta = document.createElement("div");
    meta.className = "project-meta";
    meta.textContent = `${project.fileCount} fichier${project.fileCount === 1 ? "" : "s"} · ${new Date(project.createdAt * 1000).toLocaleDateString("fr-FR")}`;
    info.append(title, meta);
    const status = document.createElement("div");
    status.className = "project-status";
    status.textContent = project.lastScan ? project.lastScan.status === "running" ? `Analyse · ${project.lastScan.progress}%` : `${project.lastScan.findings.length} résultat${project.lastScan.findings.length === 1 ? "" : "s"}` : "Non analysé";
    const actions = document.createElement("div");
    actions.className = "row-actions";
    if (project.lastScan) {
      const report = document.createElement("button");
      report.className = "icon-button";
      report.textContent = "Rapport";
      report.addEventListener("click", () => showScan(project.lastScan.id));
      actions.append(report);
    }
    const remove = document.createElement("button");
    remove.className = "icon-button";
    remove.textContent = "Supprimer";
    remove.setAttribute("aria-label", `Supprimer le projet ${project.name}`);
    remove.addEventListener("click", () => deleteProject(project.id, project.name));
    actions.append(remove);
    row.append(info, status, actions);
    return row;
  }));
}

async function refreshProjects() {
  try {
    const data = await request("/api/projects");
    projects = data.projects;
    renderProjects();
  } catch (error) { toast(error.message); }
}

function openProjectDialog() {
  $("#project-error").hidden = true;
  $("#project-form").reset();
  $("#zip-file").value = "";
  zipFile = null;
  $("#zip-label").textContent = "Sélectionner un fichier";
  projectDialog.showModal();
}
$("#new-project").addEventListener("click", openProjectDialog);
$("#empty-new-project").addEventListener("click", openProjectDialog);
$("#close-dialog").addEventListener("click", () => projectDialog.close());
$("#cancel-dialog").addEventListener("click", () => projectDialog.close());
$("#zip-file").addEventListener("change", (event) => {
  zipFile = event.target.files[0] || null;
  $("#zip-label").textContent = zipFile ? `${zipFile.name} · ${(zipFile.size / 1024 / 1024).toFixed(2)} Mo` : "Sélectionner un fichier";
});
document.querySelectorAll(".source-tab").forEach((tab) => tab.addEventListener("click", () => {
  sourceMode = tab.dataset.source;
  document.querySelectorAll(".source-tab").forEach((item) => item.classList.toggle("active", item === tab));
  $("#zip-source").hidden = sourceMode !== "zip";
  $("#paste-source").hidden = sourceMode !== "paste";
}));

$("#project-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = $("#start-scan");
  const errorNode = $("#project-error");
  errorNode.hidden = true;
  button.disabled = true;
  let scanId;
  try {
    const name = $("#project-name").value.trim();
    if (sourceMode === "zip") {
      if (!zipFile) throw new Error("Choisissez une archive ZIP.");
      if (zipFile.size > 30 * 1024 * 1024) throw new Error("L’archive dépasse 30 Mo.");
      const data = await request(`/api/import/zip?name=${encodeURIComponent(name)}`, {
        method: "POST",
        headers: { "Content-Type": "application/zip" },
        body: zipFile,
      });
      scanId = data.scanId;
    } else {
      const path = $("#source-path").value.trim();
      const content = $("#source-code").value;
      if (!content.trim()) throw new Error("Collez du code source avant de lancer l’analyse.");
      if (path.startsWith("/") || path.includes("..") || path.includes("\\")) throw new Error("Le nom de fichier doit être un chemin relatif simple.");
      const data = await request("/api/projects", {
        method: "POST",
        body: JSON.stringify({ name, files: [{ path, content }] }),
      });
      scanId = data.scanId;
    }
    projectDialog.close();
    await refreshProjects();
    await showScan(scanId);
  } catch (error) {
    errorNode.textContent = error.message;
    errorNode.hidden = false;
  } finally { button.disabled = false; }
});

async function showScan(scanId) {
  clearTimeout(scanPollTimer);
  $("#findings-list").replaceChildren();
  $("#scan-title").textContent = "Analyse en cours";
  $("#scan-subtitle").textContent = "Lecture des fichiers source.";
  $("#scan-progress-wrap").hidden = false;
  $("#close-scan").disabled = true;
  scanDialog.showModal();
  await pollScan(scanId);
}

async function pollScan(scanId) {
  try {
    const { scan } = await request(`/api/scans/${encodeURIComponent(scanId)}`);
    $("#scan-title").textContent = scan.status === "completed" ? "Analyse terminée" : scan.status === "failed" ? "Analyse interrompue" : "Analyse en cours";
    $("#scan-subtitle").textContent = scan.projectName;
    $("#progress-percent").textContent = `${scan.progress}%`;
    $("#progress-caption").textContent = scan.status === "completed" ? "Analyse terminée" : scan.status === "failed" ? "Analyse non terminée" : "Lecture progressive des fichiers…";
    $("#progress-bar").style.width = `${scan.progress}%`;
    $("#progress-files").textContent = `${scan.completedFiles} / ${scan.fileCount} fichier${scan.fileCount === 1 ? "" : "s"}`;
    renderFindings(scan.findings);
    if (scan.error) $("#findings-list").prepend(Object.assign(document.createElement("p"), { className: "message error-message", textContent: scan.error }));
    const finished = scan.status === "completed" || scan.status === "failed";
    $("#close-scan").disabled = !finished;
    if (finished) {
      await refreshProjects();
    } else {
      scanPollTimer = setTimeout(() => pollScan(scanId), 650);
    }
  } catch (error) {
    $("#scan-title").textContent = "Impossible de charger le rapport";
    $("#scan-subtitle").textContent = error.message;
    $("#close-scan").disabled = false;
  }
}

function renderFindings(findings) {
  const list = $("#findings-list");
  if (!findings.length) {
    list.innerHTML = '<div class="no-findings">Aucune correspondance de règle pour les fichiers déjà traités. Cela ne garantit pas l’absence de vulnérabilité.</div>';
    return;
  }
  list.replaceChildren(...findings.map((item) => {
    const article = document.createElement("article");
    article.className = "finding";
    const top = document.createElement("div");
    top.className = "finding-top";
    const severity = document.createElement("span");
    severity.className = `badge badge-${item.severity}`;
    severity.textContent = item.severity === "info" ? "info" : item.severity;
    const title = document.createElement("h3");
    title.textContent = item.title;
    top.append(severity, title);
    const location = document.createElement("div");
    location.className = "finding-location";
    location.textContent = `${item.file}:${item.line} · ${item.ruleId}`;
    const explanation = document.createElement("p");
    explanation.textContent = item.explanation;
    const evidence = document.createElement("code");
    evidence.textContent = item.evidence;
    const advice = document.createElement("p");
    advice.textContent = `Piste de correction : ${item.recommendation}`;
    article.append(top, location, explanation, evidence, advice);
    return article;
  }));
}

$("#close-scan").addEventListener("click", () => { clearTimeout(scanPollTimer); scanDialog.close(); });
async function deleteProject(id, name) {
  if (!window.confirm(`Supprimer « ${name} », son code et son historique ?`)) return;
  try {
    await request(`/api/projects/${encodeURIComponent(id)}`, { method: "DELETE" });
    await refreshProjects();
    toast("Projet et historique supprimés.");
  } catch (error) { toast(error.message); }
}

document.querySelectorAll("[data-view]").forEach((button) => button.addEventListener("click", () => {
  const requested = button.dataset.view;
  const wifiView = requested === "wifi";
  $("#page-content").hidden = wifiView;
  $("#wifi-page").hidden = !wifiView;
  if (wifiView) {
    $("#crumb-title").textContent = "WIFI REAL CODE";
    window.scrollTo({ top: 0, behavior: "smooth" });
  } else if (requested === "projects") {
    $("#crumb-title").textContent = "Projets";
    $("#metric-projects").scrollIntoView({ behavior: "smooth", block: "center" });
  } else if (requested === "findings") {
    $("#crumb-title").textContent = "Rapports";
    const latest = projects.find((project) => project.lastScan);
    if (latest) showScan(latest.lastScan.id);
    else toast("Aucun rapport disponible.");
  } else {
    $("#crumb-title").textContent = "Vue d’ensemble";
    window.scrollTo({ top: 0, behavior: "smooth" });
  }
  document.querySelectorAll(".nav-item[data-view]").forEach((item) => item.classList.toggle("active", item === button));
}));

setTheme();
if (token) showApp(); else showAuth();
