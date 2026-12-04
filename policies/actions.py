"""
Single source of truth for Zero Trust resource actions.
Strictly standardizes actions to exactly four: OPEN, DOWNLOAD, UPDATE, DELETE.
Display labels: Open, Download, Update, Delete.
"""

ACTION_OPEN = 'OPEN'
ACTION_DOWNLOAD = 'DOWNLOAD'
ACTION_UPDATE = 'UPDATE'
ACTION_DELETE = 'DELETE'

ALL_ACTIONS = [
    ACTION_OPEN,
    ACTION_DOWNLOAD,
    ACTION_UPDATE,
    ACTION_DELETE,
]

ACTION_DISPLAY_LABELS = {
    ACTION_OPEN: 'Open',
    ACTION_DOWNLOAD: 'Download',
    ACTION_UPDATE: 'Update',
    ACTION_DELETE: 'Delete',
}

ACTION_CHOICES = [
    (ACTION_OPEN, 'Open'),
    (ACTION_DOWNLOAD, 'Download'),
    (ACTION_UPDATE, 'Update'),
    (ACTION_DELETE, 'Delete'),
]

# Legacy and alias mapping to canonical four
# (READ/VIEW -> OPEN, WRITE/RIGHT/EDIT/MODIFY -> UPDATE, REMOVE -> DELETE, case-insensitive)
LEGACY_ACTION_MAP = {
    'READ': ACTION_OPEN,
    'VIEW': ACTION_OPEN,
    'OPEN': ACTION_OPEN,
    'DOWNLOAD': ACTION_DOWNLOAD,
    'WRITE': ACTION_UPDATE,
    'RIGHT': ACTION_UPDATE,
    'EDIT': ACTION_UPDATE,
    'MODIFY': ACTION_UPDATE,
    'UPDATE': ACTION_UPDATE,
    'REMOVE': ACTION_DELETE,
    'DELETE': ACTION_DELETE,
}


def normalize_action(value: str) -> str:
    """
    Normalizes any resource action name (including legacy aliases) to the canonical four:
    OPEN, DOWNLOAD, UPDATE, DELETE.
    Case-insensitive, whitespace-tolerant.
    Defaults to ACTION_OPEN if value is empty/None.
    Raises ValueError for unrecognized actions.
    """
    if not value:
        return ACTION_OPEN
    cleaned = str(value).strip().upper()
    if cleaned in LEGACY_ACTION_MAP:
        return LEGACY_ACTION_MAP[cleaned]
    raise ValueError(f"Unknown or invalid resource action: '{value}'. Expected one of {ALL_ACTIONS} or legacy aliases.")


def get_action_label(value: str) -> str:
    """
    Returns the human-friendly display label: Open, Download, Update, Delete.
    """
    canonical = normalize_action(value)
    return ACTION_DISPLAY_LABELS.get(canonical, canonical.title())
