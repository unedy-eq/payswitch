"""@brief Tests de contrat packaging Docker : Dockerfile multi-stage, .dockerignore et Compose solo/HA."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
DOCKERFILE_PATH = REPO_ROOT / "backend" / "Dockerfile"
DOCKERIGNORE_PATH = REPO_ROOT / ".dockerignore"
COMPOSE_PATH = REPO_ROOT / "docker-compose.yml"

_FORBIDDEN_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("cle live PaySwitch", re.compile(r"ps_live_[A-Za-z0-9_\-]+")),
    ("cle secrete Stripe/PSP", re.compile(r"sk_live_[A-Za-z0-9_\-]+")),
    (
        "cle base64 en dur",
        re.compile(
            r"(?i)(?:KEY|SECRET|PASSWORD|TOKEN)\s*[:=]\s*['\"]?(?!\$\{)[A-Za-z0-9+/]{42,44}={1,2}['\"]?"
        ),
    ),
)

_SENSITIVE_ENV_KEYS: frozenset[str] = frozenset(
    {
        "POSTGRES_PASSWORD",
        "MASTER_ENCRYPTION_KEY",
        "ADMIN_SESSION_SECRET",
        "IP_HASH_SALT",
        "REDIS_PASSWORD",
    }
)


def _logical_dockerfile_instructions(content: str) -> list[str]:
    """@brief Reconstruit les instructions logiques d'un Dockerfile en fusionnant les continuations.
    @param content Contenu brut du Dockerfile.
    @return Liste des instructions logiques non vides et hors commentaires.
    """
    instructions: list[str] = []
    buffer = ""
    for raw_line in content.splitlines():
        stripped = raw_line.strip()
        if not buffer and (not stripped or stripped.startswith("#")):
            continue
        if stripped.endswith("\\"):
            buffer += stripped[:-1].rstrip() + " "
            continue
        buffer += stripped
        if buffer.strip():
            instructions.append(buffer.strip())
        buffer = ""
    if buffer.strip():
        instructions.append(buffer.strip())
    return instructions


def _load_compose() -> dict[str, Any]:
    """@brief Charge et valide la structure racine YAML de docker-compose.yml.
    @return Dictionnaire YAML racine du fichier Compose.
    """
    assert COMPOSE_PATH.is_file(), f"Fichier manquant : {COMPOSE_PATH}"
    parsed = yaml.safe_load(COMPOSE_PATH.read_text(encoding="utf-8"))
    assert isinstance(parsed, dict), "docker-compose.yml doit definir un mapping YAML racine"
    return parsed


def _extract_env_map(env_raw: Any) -> dict[str, str]:
    """@brief Normalise un bloc environment Docker Compose (liste ou mapping) en dictionnaire.
    @param env_raw Valeur brute du champ environment d'un service Compose.
    @return Dictionnaire cle -> valeur sous forme de chaines.
    """
    if env_raw is None:
        return {}
    if isinstance(env_raw, dict):
        return {str(key): "" if val is None else str(val) for key, val in env_raw.items()}
    if isinstance(env_raw, list):
        result: dict[str, str] = {}
        for item in env_raw:
            entry = str(item)
            if "=" in entry:
                key, val = entry.split("=", 1)
                result[key.strip()] = val.strip()
            else:
                result[entry.strip()] = ""
        return result
    raise AssertionError(f"Format environment non supporte : {type(env_raw)!r}")


def _assert_no_hardcoded_secrets(text: str, source_label: str) -> None:
    """@brief Verifie l'absence de secrets ou cles en dur dans un fichier texte.
    @param text Contenu texte a auditer.
    @param source_label Nom logique du fichier pour les messages d'erreur.
    """
    for label, pattern in _FORBIDDEN_SECRET_PATTERNS:
        match = pattern.search(text)
        assert match is None, f"Secret interdit ({label}) detecte dans {source_label} : {match.group(0)}"


def test_dockerfile_multistage_non_root_healthcheck_and_port() -> None:
    """@brief Verifie que backend/Dockerfile est multi-stage, non-root, expose 8000 et a un HEALTHCHECK."""
    assert DOCKERFILE_PATH.is_file(), f"Fichier manquant : {DOCKERFILE_PATH}"
    content = DOCKERFILE_PATH.read_text(encoding="utf-8")
    instructions = _logical_dockerfile_instructions(content)

    stages = [
        line
        for line in instructions
        if re.match(r"(?i)^FROM\s+\S+\s+AS\s+[A-Za-z0-9_.\-]+", line)
    ]
    assert len(stages) >= 2, (
        f"Le Dockerfile doit definir au moins 2 etapes multi-stage 'FROM ... AS ...' (trouve : {len(stages)})"
    )

    user_directives = [
        match.group(1)
        for line in instructions
        if (match := re.match(r"(?i)^USER\s+(\S+)", line)) is not None
    ]
    assert user_directives, "Le Dockerfile doit definir une directive USER non-root"
    assert user_directives[-1] == "payswitch", (
        f"L'utilisateur final du Dockerfile doit etre 'payswitch' (trouve : {user_directives[-1]!r})"
    )

    assert any(
        re.match(r"(?i)^EXPOSE\s+8000(?:/tcp)?\b", line) for line in instructions
    ), "Le Dockerfile doit exposer le port 8000 (EXPOSE 8000)"

    healthchecks = [line for line in instructions if re.match(r"(?i)^HEALTHCHECK\b", line)]
    assert healthchecks, "Le Dockerfile doit definir un HEALTHCHECK"
    assert any("/v1/health" in hc for hc in healthchecks), (
        "Le HEALTHCHECK du Dockerfile doit cibler l'endpoint /v1/health"
    )


def test_dockerfile_embeds_no_env_or_hardcoded_secrets() -> None:
    """@brief Verifie que backend/Dockerfile n'embarque ni fichier .env ni secret en dur."""
    assert DOCKERFILE_PATH.is_file(), f"Fichier manquant : {DOCKERFILE_PATH}"
    content = DOCKERFILE_PATH.read_text(encoding="utf-8")
    instructions = _logical_dockerfile_instructions(content)

    for line in instructions:
        if re.match(r"(?i)^(?:COPY|ADD)\b", line):
            assert re.search(r"(?:^|[\s/])\.env(?:\.local|\.prod|\.production)?(?:\s|$)", line) is None, (
                f"Le Dockerfile ne doit jamais copier un fichier .env : {line}"
            )

    _assert_no_hardcoded_secrets(content, "backend/Dockerfile")


def test_dockerignore_excludes_sensitive_and_heavy_paths() -> None:
    """@brief Verifie que .dockerignore existe et exclut les fichiers sensibles et artefacts lourds."""
    assert DOCKERIGNORE_PATH.is_file(), f"Fichier manquant : {DOCKERIGNORE_PATH}"
    entries: set[str] = set()
    for raw_line in DOCKERIGNORE_PATH.read_text(encoding="utf-8").splitlines():
        cleaned = raw_line.strip()
        if not cleaned or cleaned.startswith("#"):
            continue
        normalized = cleaned.removeprefix("./").rstrip("/")
        entries.add(normalized)

    required_exclusions = (".env", ".git", ".venv", "node_modules", "__pycache__")
    for required in required_exclusions:
        assert any(
            entry == required or entry.endswith(f"/{required}") or entry == f"**/{required}"
            for entry in entries
        ), f".dockerignore doit exclure {required!r}"


def test_docker_compose_solo_profile_postgres_and_api_without_redis() -> None:
    """@brief Verifie le profil solo par defaut de docker-compose.yml (postgres + api sans redis)."""
    compose = _load_compose()
    services = compose.get("services")
    assert isinstance(services, dict), "docker-compose.yml doit declarer une section services"

    postgres = services.get("postgres")
    assert isinstance(postgres, dict), "Service 'postgres' manquant dans docker-compose.yml"
    assert postgres.get("image") == "postgres:16-alpine", (
        f"postgres doit utiliser 'postgres:16-alpine' (trouve : {postgres.get('image')!r})"
    )
    pg_healthcheck = postgres.get("healthcheck")
    assert isinstance(pg_healthcheck, dict) and pg_healthcheck.get("test"), (
        "Service 'postgres' doit declarer un healthcheck avec une commande test"
    )
    pg_env = _extract_env_map(postgres.get("environment"))
    pg_password = pg_env.get("POSTGRES_PASSWORD", "")
    assert "${" in pg_password and "}" in pg_password, (
        "POSTGRES_PASSWORD doit utiliser une substitution ${...} sans mot de passe hardcode"
    )

    api = services.get("api")
    assert isinstance(api, dict), "Service 'api' manquant dans docker-compose.yml"
    assert not api.get("profiles"), (
        "Service 'api' doit demarrer par defaut en mode solo sans etre restreint a un profil"
    )
    api_healthcheck = api.get("healthcheck")
    assert isinstance(api_healthcheck, dict) and api_healthcheck.get("test"), (
        "Service 'api' doit declarer un healthcheck avec une commande test"
    )

    api_env = _extract_env_map(api.get("environment"))
    deployment_mode = api_env.get("DEPLOYMENT_MODE", "")
    assert re.match(r"^(?:solo|\$\{DEPLOYMENT_MODE:?-\s*solo\})$", deployment_mode), (
        f"api doit definir DEPLOYMENT_MODE avec defaut 'solo' (trouve : {deployment_mode!r})"
    )

    depends_on = api.get("depends_on")
    assert isinstance(depends_on, dict), (
        "api.depends_on doit utiliser la forme mapping avec condition: service_healthy"
    )
    pg_dep = depends_on.get("postgres")
    assert isinstance(pg_dep, dict) and pg_dep.get("condition") == "service_healthy", (
        "api doit dependre de postgres avec condition: service_healthy"
    )
    assert "redis" not in depends_on, (
        "api ne doit pas declarer de dependance obligatoire vers redis en mode solo"
    )


def test_docker_compose_ha_profile_isolates_redis_and_worker() -> None:
    """@brief Verifie que redis (redis:7-alpine) et worker sont cantonnes au profil ha."""
    compose = _load_compose()
    services = compose.get("services")
    assert isinstance(services, dict), "docker-compose.yml doit declarer une section services"

    redis_service = services.get("redis")
    assert isinstance(redis_service, dict), "Service 'redis' manquant dans docker-compose.yml"
    assert redis_service.get("image") == "redis:7-alpine", (
        f"redis doit utiliser 'redis:7-alpine' (trouve : {redis_service.get('image')!r})"
    )
    assert redis_service.get("profiles") == ["ha"], (
        f"redis doit etre cantonne au profil ['ha'] (trouve : {redis_service.get('profiles')!r})"
    )

    worker_service = services.get("worker")
    assert isinstance(worker_service, dict), "Service 'worker' manquant dans docker-compose.yml"
    assert worker_service.get("profiles") == ["ha"], (
        f"worker doit etre cantonne au profil ['ha'] (trouve : {worker_service.get('profiles')!r})"
    )


def test_docker_compose_contains_no_hardcoded_secrets() -> None:
    """@brief Verifie l'absence totale de secrets ou cles en dur dans docker-compose.yml."""
    assert COMPOSE_PATH.is_file(), f"Fichier manquant : {COMPOSE_PATH}"
    raw_content = COMPOSE_PATH.read_text(encoding="utf-8")
    _assert_no_hardcoded_secrets(raw_content, "docker-compose.yml")

    compose = _load_compose()
    services = compose.get("services")
    assert isinstance(services, dict), "docker-compose.yml doit declarer une section services"

    for service_name, service_cfg in services.items():
        if not isinstance(service_cfg, dict):
            continue
        env_map = _extract_env_map(service_cfg.get("environment"))
        for key, value in env_map.items():
            if key in _SENSITIVE_ENV_KEYS and value:
                assert "${" in value and "}" in value, (
                    f"La variable sensible {key} du service {service_name} doit utiliser "
                    f"une substitution ${{...}} et non une valeur en dur"
                )
