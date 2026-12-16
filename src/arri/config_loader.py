from __future__ import annotations

import json
import os
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional

# The package folder. The config/ and data/ folders are in it. Thus an
# installed copy finds its files from any working directory.
PACKAGE_DIR = Path(__file__).resolve().parent

# This environment variable gives the path of a JSON file. That file replaces
# config/llm.json.
LLM_CONFIG_ENV = "ARRI_LLM_CONFIG"

# The user model settings file in the ARRI state folder. The GUI writes it.
# It has the format of config/llm.json. Its keys replace the same keys of the
# packaged file. The GUI writes only base_url and model. The file never holds
# an API key: the writer refuses that key and the loader ignores it.
USER_LLM_FILE_NAME = "llm.json"
USER_LLM_WRITE_KEYS = ("base_url", "model")
USER_LLM_KEY_FIELD = "api_key"

# v0.3.0 (CR-17 X2) removes the weights. ARRI ranks by access, not by a
# score. When this variable is set, ARRI prints WEIGHTS_NOTICE once on stderr
# and continues. It never opens the file that the variable names.
RISK_WEIGHTS_ENV = "ARRI_RISK_WEIGHTS"
WEIGHTS_NOTICE = "ARRI_RISK_WEIGHTS is no longer used: ARRI ranks by access, not by a score."


@dataclass(frozen=True)
class RiskConfig:
    # role name -> classification bucket, from config/role_taxonomy.json.
    # The classifier uses it only for a role without a definition.
    role_taxonomy: Dict[str, str]


def weights_notice() -> Optional[str]:
    """
    Give WEIGHTS_NOTICE when ARRI_RISK_WEIGHTS is set, else None.

    The function only reads the variable. It does not open the file.
    """
    if os.environ.get(RISK_WEIGHTS_ENV, "").strip():
        return WEIGHTS_NOTICE
    return None


def print_weights_notice() -> None:
    """Print WEIGHTS_NOTICE on stderr when ARRI_RISK_WEIGHTS is set (CR-17 X2)."""
    notice = weights_notice()
    if notice:
        sys.stdout.flush()
        print(notice, file=sys.stderr)


def _load_json(path: Path) -> Dict[str, Any]:
    if not path.exists():
        raise FileNotFoundError(f"Config file not found: {path}")
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def _llm_settings(raw: Dict[str, Any]) -> Dict[str, Any]:
    """
    Keep only the settings of an LLM settings file.

    A key that starts with an underscore is a comment. The key "presets" is
    a list of example endpoints. A key "api_key" is never a setting, because
    ARRI never reads an API key from a file. Thus this function removes them.
    """
    return {
        key: value
        for key, value in raw.items()
        if not str(key).startswith("_") and key not in ("presets", USER_LLM_KEY_FIELD)
    }


def user_llm_config_path() -> Path:
    """
    Give the path of the user model settings file: <state dir>/llm.json.

    The state folder is arri.signin.state_dir() (ARRI_STATE_DIR, or ~/.arri).
    The function only makes a path.
    """
    # signin imports azure-identity. Import it here, not at the top.
    from . import signin

    return signin.state_dir() / USER_LLM_FILE_NAME


def load_user_llm_settings() -> Dict[str, Any]:
    """
    Read the user model settings file. Give {} when the file is absent.

    The GUI writes this file. It has the format of config/llm.json. The
    result has no comment, no "presets" and no "api_key". A file that is not
    a JSON object raises ValueError, and the message names the file.
    """
    path = user_llm_config_path()
    if not path.is_file():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"The user model settings file {path} is not correct JSON: {exc}") from exc
    if not isinstance(raw, dict):
        raise ValueError(f"The user model settings file {path} must be a JSON object.")
    return _llm_settings(raw)


def write_user_llm_settings(values: Dict[str, Any]) -> Path:
    """
    Write base_url and model to the user model settings file. Give its path.

    values can have only the keys base_url and model, and each value must be
    text. Any other key raises ValueError. Thus an API key never goes into
    the file. The other keys of a file that is there stay as they are.

    The write is atomic: a temporary file in the same folder, then
    os.replace. The function makes the folder when it does not exist. A
    failure leaves the old file complete.
    """
    for key, value in values.items():
        if key not in USER_LLM_WRITE_KEYS:
            raise ValueError(
                f"The user model settings file takes only {', '.join(USER_LLM_WRITE_KEYS)}. "
                "It never holds an API key."
            )
        if not isinstance(value, str):
            raise ValueError(f"The value of {key} must be text.")

    path = user_llm_config_path()
    data: Dict[str, Any] = {}
    if path.is_file():
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (ValueError, RecursionError) as exc:
            raise ValueError(
                f"The user model settings file {path} is not correct JSON. Correct or delete it: {exc}"
            ) from exc
        if not isinstance(raw, dict):
            raise ValueError(f"The user model settings file {path} must be a JSON object. Correct or delete it.")
        data = {key: value for key, value in raw.items() if key != USER_LLM_KEY_FIELD}
    data.update(values)

    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    handle, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as tmp:
            tmp.write(json.dumps(data, indent=2) + "\n")
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return path


def load_llm_defaults(project_root: Path | None = None) -> Dict[str, Any]:
    """
    Read the LLM endpoint settings from config/llm.json. These are not secrets.

    The file is optional. You can set LLM_BASE_URL, LLM_MODEL and LLM_API_KEY in
    the environment instead. Thus, if the file is absent, this function returns
    an empty result. It does not raise an error.

    A key that starts with an underscore is a comment in the JSON file. The key
    "presets" is a list of example endpoints. Neither is a setting. Thus this
    function removes both. This function never reads an API key from the file.

    This is the order:
    1. ARRI_LLM_CONFIG can give the path of a different JSON file. That file
       replaces all the files below. If that file is absent, this function
       raises FileNotFoundError, because the user asked for that file.
    2. Else the packaged config/llm.json. Then the keys of the user model
       settings file (<state dir>/llm.json, see user_llm_config_path)
       replace the same keys of the packaged file.
    A project_root argument ignores ARRI_LLM_CONFIG and the user file.
    """
    override = os.environ.get(LLM_CONFIG_ENV, "").strip()
    use_user_file = False
    if override and project_root is None:
        llm_path = Path(override).expanduser()
        if not llm_path.exists():
            raise FileNotFoundError(f"{LLM_CONFIG_ENV} names a file that does not exist: {llm_path}")
    else:
        root = project_root or PACKAGE_DIR
        llm_path = root / "config" / "llm.json"
        use_user_file = project_root is None

    settings: Dict[str, Any] = {}
    if llm_path.exists():
        raw = _load_json(llm_path)
        if not isinstance(raw, dict):
            raise ValueError(f"{llm_path} must be a JSON object")
        settings = {
            key: value
            for key, value in raw.items()
            if not key.startswith("_") and key != "presets"
        }

    if use_user_file:
        settings.update(load_user_llm_settings())
    return settings


def packaged_llm_presets() -> Dict[str, Dict[str, Any]]:
    """
    Give the "presets" block of the packaged config/llm.json.

    The block is a list of example endpoints. load_llm_defaults() does not
    read it, and it sets no endpoint. The GUI uses it only to show the
    entries of its provider list (CR-14 K1). A missing or bad block gives {}.
    """
    path = PACKAGE_DIR / "config" / "llm.json"
    try:
        raw = _load_json(path)
    except (OSError, ValueError):
        return {}
    presets = raw.get("presets") if isinstance(raw, dict) else None
    if not isinstance(presets, dict):
        return {}
    return {str(k): dict(v) for k, v in presets.items() if isinstance(v, dict)}


def load_risk_config(project_root: Path | None = None) -> RiskConfig:
    """
    Load the analyst taxonomy file config/role_taxonomy.json.

    The file is optional. If it is missing, each role is classified from
    its permissions only, and a role without a definition is
    custom_or_unknown. v0.3.0 has no weights file (CR-17 X1).
    """
    root = project_root or PACKAGE_DIR
    taxonomy_path = root / "config" / "role_taxonomy.json"

    if not taxonomy_path.exists():
        return RiskConfig(role_taxonomy={})

    taxonomy = _load_json(taxonomy_path)
    if not isinstance(taxonomy, dict):
        raise ValueError(f"{taxonomy_path} must be a JSON object mapping role_name -> bucket")
    return RiskConfig(role_taxonomy={k: str(v) for k, v in taxonomy.items()})
