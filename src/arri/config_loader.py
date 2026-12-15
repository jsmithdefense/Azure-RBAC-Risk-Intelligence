from __future__ import annotations

import json
import math
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Union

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

# This environment variable gives the path of a JSON file. That file replaces
# config/risk_weights.json. The taxonomy file still comes from the package.
RISK_WEIGHTS_ENV = "ARRI_RISK_WEIGHTS"

# The sections of a weights file. Each one is a JSON object of numbers.
WEIGHT_SECTIONS = (
    "role_weights",
    "scope_weights",
    "principal_modifiers",
    "severity_thresholds",
    "cumulative_severity_thresholds",
)

# A weight is an integer in the packaged file. A custom file can also give a
# float.
Weight = Union[int, float]

# The limits of a value in a custom weights file. A score is a sum of weights,
# so a very large weight gives a score that has no meaning. Only a principal
# modifier can be less than 0.
WEIGHT_LIMIT = 1000000
THRESHOLD_SECTIONS = ("severity_thresholds", "cumulative_severity_thresholds")
# The severity levels of a threshold section, from the highest to the lowest.
THRESHOLD_ORDER = ("critical", "high", "medium")


@dataclass(frozen=True)
class RiskConfig:
    role_weights: Dict[str, Weight]
    scope_weights: Dict[str, Weight]
    principal_modifiers: Dict[str, Weight]
    severity_thresholds: Dict[str, Weight]
    cumulative_severity_thresholds: Dict[str, Weight]
    role_taxonomy: Dict[str, str]
    # True when the weights come from the file that ARRI_RISK_WEIGHTS names.
    custom_weights: bool = False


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


def _without_comments(data: Dict[str, Any]) -> Dict[str, Any]:
    """Remove each key that starts with an underscore. Such a key is a comment."""
    return {key: value for key, value in data.items() if not str(key).startswith("_")}


def _short(value: Any) -> str:
    """Give a value as a short text for an error message."""
    try:
        text = repr(value)
    except ValueError:
        # Python does not print an integer with too many digits.
        return "an integer with too many digits"
    return text if len(text) <= 40 else f"{text[:37]}..."


def _load_custom_weights(path: Path, packaged: Dict[str, Any]) -> Dict[str, Dict[str, Weight]]:
    """
    Read and examine the weights file that ARRI_RISK_WEIGHTS names.

    The file must have the same sections and the same keys as the packaged
    file. A key that starts with an underscore is a comment, at the top level
    and in a section.

    Each value must be a finite number, from 0 to 1000000. A value in
    principal_modifiers can also be less than 0, down to -1000000. In each
    threshold section, critical must be more than high, and high must be
    more than medium.

    Each other file raises ValueError. The message names the file, the
    section and the key. Thus a wrong file never gives a wrong score
    silently.
    """
    if not path.is_file():
        raise FileNotFoundError(f"{RISK_WEIGHTS_ENV} names a file that does not exist: {path}")

    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, RecursionError) as exc:
        # json.JSONDecodeError and UnicodeDecodeError are ValueError types.
        # Python also raises ValueError for an integer with too many digits.
        # RecursionError is for a file with too many levels.
        raise ValueError(f"{path} ({RISK_WEIGHTS_ENV}) is not correct JSON: {exc}") from exc
    if not isinstance(raw, dict):
        raise ValueError(f"{path} ({RISK_WEIGHTS_ENV}) must be a JSON object with the weight sections.")

    data = _without_comments(raw)
    for name in data:
        if name not in WEIGHT_SECTIONS:
            raise ValueError(
                f"{path} ({RISK_WEIGHTS_ENV}) has the unknown section '{name}'. "
                f"The sections are: {', '.join(WEIGHT_SECTIONS)}."
            )

    out: Dict[str, Dict[str, Weight]] = {}
    for section in WEIGHT_SECTIONS:
        if section not in data:
            raise ValueError(f"{path} ({RISK_WEIGHTS_ENV}) does not have the section '{section}'.")
        if not isinstance(data[section], dict):
            raise ValueError(f"{path} ({RISK_WEIGHTS_ENV}): the section '{section}' must be a JSON object.")

        values = _without_comments(data[section])
        wanted = _without_comments(packaged[section])
        for key in wanted:
            if key not in values:
                raise ValueError(
                    f"{path} ({RISK_WEIGHTS_ENV}): the section '{section}' does not have the key '{key}'."
                )
        for key, value in values.items():
            if key not in wanted:
                raise ValueError(
                    f"{path} ({RISK_WEIGHTS_ENV}): the section '{section}' has the unknown key '{key}'. "
                    f"The keys are: {', '.join(wanted)}."
                )
            # bool is a subclass of int in Python, but true is not a weight.
            # NaN and Infinity are floats, but they are not usable weights.
            # JSON gives Infinity for a number that is too large for a float,
            # for example 1e400.
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or (isinstance(value, float) and not math.isfinite(value))
            ):
                raise ValueError(
                    f"{path} ({RISK_WEIGHTS_ENV}): the value of '{key}' in the section '{section}' "
                    f"must be a finite number. It is {_short(value)}."
                )
            lowest = -WEIGHT_LIMIT if section == "principal_modifiers" else 0
            if not lowest <= value <= WEIGHT_LIMIT:
                raise ValueError(
                    f"{path} ({RISK_WEIGHTS_ENV}): the value of '{key}' in the section '{section}' "
                    f"must be from {lowest} to {WEIGHT_LIMIT}. It is {_short(value)}."
                )
        if section in THRESHOLD_SECTIONS:
            levels = [values[name] for name in THRESHOLD_ORDER if name in values]
            if any(high <= low for high, low in zip(levels, levels[1:])):
                raise ValueError(
                    f"{path} ({RISK_WEIGHTS_ENV}): the section '{section}' must have "
                    f"{' > '.join(THRESHOLD_ORDER)}. It has "
                    + ", ".join(f"{name} {_short(values[name])}" for name in THRESHOLD_ORDER if name in values)
                    + "."
                )
        out[section] = dict(values)
    return out


def load_risk_config(project_root: Path | None = None) -> RiskConfig:
    """
    Loads risk scoring weights and optional taxonomy mapping from config/.

    The taxonomy file is optional. If missing, roles will be classified
    dynamically using permission inspection.

    ARRI_RISK_WEIGHTS can give the path of a different weights file. That
    file replaces config/risk_weights.json, and custom_weights is then True.
    The function reads the variable at each call. If the file is absent, the
    function raises FileNotFoundError. If the file is not correct, the
    function raises ValueError. A project_root argument ignores
    ARRI_RISK_WEIGHTS.
    """
    root = project_root or PACKAGE_DIR
    cfg_dir = root / "config"

    weights_path = cfg_dir / "risk_weights.json"
    taxonomy_path = cfg_dir / "role_taxonomy.json"

    weights = _load_json(weights_path)

    # Taxonomy file is optional
    if taxonomy_path.exists():
        taxonomy = _load_json(taxonomy_path)

        if not isinstance(taxonomy, dict):
            raise ValueError(
                f"{taxonomy_path} must be a JSON object mapping role_name -> bucket"
            )

        taxonomy_map = {k: str(v) for k, v in taxonomy.items()}
    else:
        taxonomy_map = {}

    # Validate weights structure
    for k in WEIGHT_SECTIONS:
        if k not in weights or not isinstance(weights[k], dict):
            raise ValueError(f"{weights_path} missing or invalid key: {k}")

    override = os.environ.get(RISK_WEIGHTS_ENV, "").strip()
    if override and project_root is None:
        custom = _load_custom_weights(Path(override).expanduser(), weights)
        return RiskConfig(role_taxonomy=taxonomy_map, custom_weights=True, **custom)

    return RiskConfig(
        role_weights={k: int(v) for k, v in weights["role_weights"].items()},
        scope_weights={k: int(v) for k, v in weights["scope_weights"].items()},
        principal_modifiers={k: int(v) for k, v in weights["principal_modifiers"].items()},
        severity_thresholds={k: int(v) for k, v in weights["severity_thresholds"].items()},
        cumulative_severity_thresholds={
            k: int(v) for k, v in weights["cumulative_severity_thresholds"].items()
        },
        role_taxonomy=taxonomy_map,
    )
