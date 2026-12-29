from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Iterable


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    pattern: re.Pattern[str]
    explanation: str
    recommendation: str
    extensions: frozenset[str] | None = None


RULES = (
    Rule(
        "secret.inline",
        "Identifiant potentiellement exposé",
        "high",
        re.compile(
            r"""(?ix)\b(?:api[_-]?key|secret|password|token)\b\s*[:=]\s*["'][^"' \r\n]{8,}["']"""
        ),
        "Une valeur ressemblant à un secret est écrite directement dans le fichier.",
        "Révoquez la valeur si elle est réelle, puis chargez le secret depuis un gestionnaire dédié ou une variable d’environnement.",
    ),
    Rule(
        "python.eval",
        "Évaluation dynamique",
        "high",
        re.compile(r"\beval\s*\("),
        "eval() interprète une chaîne comme du code et peut exécuter une entrée non fiable.",
        "Remplacez eval() par un parseur limité au format de données attendu; validez les entrées.",
        frozenset({".py"}),
    ),
    Rule(
        "python.sql-format",
        "Requête SQL construite par interpolation",
        "high",
        re.compile(r"""(?i)(?:execute|executemany)\s*\(\s*(?:f["']|["'][^"']*%s)"""),
        "Une requête construite par interpolation peut permettre une injection SQL.",
        "Utilisez les paramètres liés du pilote SQL au lieu de concaténer/interpoler les valeurs.",
        frozenset({".py"}),
    ),
    Rule(
        "web.dynamic-code",
        "Exécution dynamique de code",
        "medium",
        re.compile(r"\b(?:eval|new\s+Function)\s*\("),
        "L’exécution de chaînes comme du code accroît le risque d’injection si une donnée est contrôlable.",
        "Évitez l’évaluation dynamique; utilisez des fonctions explicites et validez les entrées.",
        frozenset({".js", ".jsx", ".ts", ".tsx"}),
    ),
    Rule(
        "crypto.weak-hash",
        "Fonction de hachage faible",
        "medium",
        re.compile(r"(?i)\b(?:md5|sha1)\s*\("),
        "MD5 et SHA-1 ne conviennent pas aux usages cryptographiques sensibles.",
        "Choisissez une primitive moderne adaptée au besoin; pour les mots de passe, utilisez un algorithme dédié comme Argon2id ou scrypt.",
    ),
    Rule(
        "tls.verification-disabled",
        "Vérification TLS désactivée",
        "high",
        re.compile(r"(?i)(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false)"),
        "La désactivation de la vérification des certificats facilite les attaques de type interception.",
        "Réactivez la vérification des certificats et configurez correctement la chaîne de confiance.",
    ),
    Rule(
        "container.privileged",
        "Conteneur configuré en mode privilégié",
        "high",
        re.compile(r"(?im)^\s*privileged\s*:\s*true\s*$"),
        "Le mode privilégié réduit fortement l’isolation du conteneur.",
        "Retirez le mode privilégié et accordez uniquement les capacités strictement nécessaires.",
        frozenset({".yml", ".yaml"}),
    ),
    Rule(
        "container.floating-tag",
        "Image de conteneur avec tag flottant",
        "low",
        re.compile(r"(?im)^\s*FROM\s+\S+:latest\s*$"),
        "Le tag latest rend les déploiements non reproductibles et peut introduire des changements imprévus.",
        "Épinglez une version et, pour les environnements sensibles, un digest d’image vérifié.",
        frozenset({".dockerfile"}),
    ),
)

SOURCE_EXTENSIONS = frozenset(
    {
        ".py", ".java", ".kt", ".js", ".jsx", ".ts", ".tsx", ".php", ".c",
        ".h", ".cc", ".cpp", ".hpp", ".cs", ".go", ".rs", ".html", ".css",
        ".sql", ".yml", ".yaml", ".json", ".xml", ".dockerfile", ".sh",
    }
)
MANIFEST_NAMES = frozenset(
    {
        "requirements.txt", "pyproject.toml", "package.json", "package-lock.json",
        "yarn.lock", "pnpm-lock.yaml", "pom.xml", "build.gradle", "build.gradle.kts",
        "composer.json", "composer.lock", "go.mod", "go.sum", "cargo.toml",
        "cargo.lock", "packages.config", "dockerfile",
    }
)


def analyze_files(files: Iterable[tuple[str, str]]) -> list[dict[str, object]]:
    findings: list[dict[str, object]] = []
    for path, content in files:
        basename = path.rsplit("/", 1)[-1].lower()
        extension = ".dockerfile" if basename == "dockerfile" else "." + basename.rsplit(".", 1)[-1] if "." in basename else ""
        if basename in MANIFEST_NAMES:
            findings.append(
                {
                    "id": "dependency.manifest",
                    "title": "Manifeste de dépendances détecté",
                    "severity": "info",
                    "file": path,
                    "line": 1,
                    "evidence": basename,
                    "explanation": "Ce projet déclare des dépendances; leur état n’a pas été comparé à un flux d’avis de sécurité.",
                    "recommendation": "Configurez un moteur d’audit de dépendances et examinez ses résultats.",
                }
            )
        if extension not in SOURCE_EXTENSIONS:
            continue
        lines = content.splitlines()
        for number, line in enumerate(lines, start=1):
            for rule in RULES:
                if rule.extensions is not None and extension not in rule.extensions:
                    continue
                match = rule.pattern.search(line)
                if not match:
                    continue
                finding = asdict(rule)
                finding.pop("pattern")
                finding.pop("extensions")
                finding.update(
                    {
                        "file": path,
                        "line": number,
                        "evidence": match.group(0)[:120],
                    }
                )
                findings.append(finding)
    return findings
