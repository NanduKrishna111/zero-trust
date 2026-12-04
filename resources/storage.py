import os
import uuid
from pathlib import Path
from django.conf import settings
from django.core.exceptions import ValidationError

ALLOWED_PROVIDERS = {
    'AWS': 'aws',
    'Azure': 'azure',
    'GCP': 'gcp',
}

ALLOWED_EXTENSIONS = {'.txt', '.csv', '.pdf'}

DISALLOWED_EXTENSIONS = {
    '.exe', '.dll', '.so', '.bin', '.sh', '.bat', '.cmd', '.ps1',
    '.vbs', '.js', '.py', '.pyd', '.msi', '.com', '.scr', '.jar',
    '.war', '.php', '.jsp', '.asp', '.aspx', '.cgi', '.pl'
}

MAX_FILE_SIZE_BYTES = 10 * 1024 * 1024  # 10 MB


def get_environment_storage_dir(provider_or_environment):
    """
    Returns the absolute path to the isolated storage directory for a simulated cloud provider.
    e.g., media/simulated_clouds/aws/
    """
    if hasattr(provider_or_environment, 'provider'):
        provider = provider_or_environment.provider
    else:
        provider = str(provider_or_environment)

    provider_slug = ALLOWED_PROVIDERS.get(provider, provider.lower().strip())
    media_root = getattr(settings, 'MEDIA_ROOT', Path(settings.BASE_DIR) / 'media')
    env_dir = Path(media_root) / 'simulated_clouds' / provider_slug
    env_dir.mkdir(parents=True, exist_ok=True)
    return env_dir.resolve()


def validate_uploaded_file(uploaded_file):
    """
    Validates uploaded file size, extension, and content headers/magic bytes.
    Rejects executables, scripts, and spoofed extensions.
    Returns: (detected_extension, mime_type)
    """
    if not uploaded_file:
        raise ValidationError("No file provided.")

    # 1. File size check
    file_size = uploaded_file.size
    if file_size <= 0:
        raise ValidationError("Uploaded file is empty.")
    if file_size > MAX_FILE_SIZE_BYTES:
        max_mb = MAX_FILE_SIZE_BYTES // (1024 * 1024)
        raise ValidationError(f"File size exceeds maximum allowed limit of {max_mb} MB.")

    original_name = uploaded_file.name or ""
    name_lower = original_name.lower().strip()
    ext = Path(name_lower).suffix

    # 2. Extension check
    if ext in DISALLOWED_EXTENSIONS:
        raise ValidationError(f"Security error: Executable files with extension '{ext}' are strictly prohibited.")

    if ext not in ALLOWED_EXTENSIONS:
        raise ValidationError(f"Unsupported file type '{ext}'. Allowed types: TXT, CSV, PDF.")

    # 3. Content inspection & magic bytes check
    initial_pos = uploaded_file.tell() if hasattr(uploaded_file, 'tell') else 0
    header_bytes = uploaded_file.read(2048)
    if hasattr(uploaded_file, 'seek'):
        uploaded_file.seek(initial_pos)

    # Check for executable magic numbers
    if header_bytes.startswith(b'MZ'):
        raise ValidationError("Security violation: Windows executable signature detected.")
    if header_bytes.startswith(b'\x7fELF'):
        raise ValidationError("Security violation: Linux executable signature detected.")
    if header_bytes.startswith(b'#!'):
        raise ValidationError("Security violation: Shell script execution signature detected.")
    if b'\x00' in header_bytes and ext in ('.txt', '.csv'):
        raise ValidationError("Security violation: Binary null bytes detected in text/csv document.")

    # Specific format verification
    if ext == '.pdf':
        if not header_bytes.startswith(b'%PDF-'):
            raise ValidationError("Invalid PDF format: File header does not match PDF signature.")
        mime_type = "application/pdf"
    elif ext == '.csv':
        try:
            header_bytes.decode('utf-8')
        except UnicodeDecodeError:
            try:
                header_bytes.decode('latin-1')
            except Exception:
                raise ValidationError("Invalid CSV: Unable to parse document text encoding.")
        mime_type = "text/csv"
    elif ext == '.txt':
        try:
            header_bytes.decode('utf-8')
        except UnicodeDecodeError:
            try:
                header_bytes.decode('latin-1')
            except Exception:
                raise ValidationError("Invalid TXT: Unable to parse document text encoding.")
        mime_type = "text/plain"
    else:
        mime_type = "application/octet-stream"

    return ext, mime_type


def save_resource_file(cloud_environment, uploaded_file):
    """
    Saves an uploaded resource file safely in the isolated environment folder.
    Generates a safe UUID-based server-side filename.
    Returns:
        tuple: (relative_or_safe_path, original_filename, file_size, mime_type)
    """
    ext, mime_type = validate_uploaded_file(uploaded_file)
    target_dir = get_environment_storage_dir(cloud_environment)

    # Generate unpredictable, safe server-side storage filename
    safe_filename = f"{uuid.uuid4().hex}{ext}"
    destination_path = (target_dir / safe_filename).resolve()

    # Prevent path traversal
    verify_path_safety(destination_path, target_dir)

    # Write file content in chunks
    with open(destination_path, 'wb+') as destination:
        for chunk in uploaded_file.chunks():
            destination.write(chunk)

    original_filename = Path(uploaded_file.name).name
    file_size = destination_path.stat().st_size

    # Store relative path from BASE_DIR for portable referencing
    try:
        relative_path = str(destination_path.relative_to(Path(settings.BASE_DIR))).replace('\\', '/')
    except ValueError:
        relative_path = str(destination_path).replace('\\', '/')

    return relative_path, original_filename, file_size, mime_type


def verify_path_safety(target_path, expected_parent_dir):
    """
    Verifies that the target path does not escape the expected directory (anti-path-traversal).
    """
    resolved_target = Path(target_path).resolve()
    resolved_parent = Path(expected_parent_dir).resolve()

    try:
        resolved_target.relative_to(resolved_parent)
    except ValueError:
        raise PermissionError(f"Access Denied: Path traversal detected outside {resolved_parent}")


def resolve_absolute_file_path(stored_path, cloud_environment=None):
    """
    Resolves the stored path to an absolute Path object and verifies safety.
    Accepts files in media/simulated_clouds/<provider> as well as built-in simulated_cloud/.
    """
    if not stored_path:
        return None

    path_obj = Path(stored_path)
    if not path_obj.is_absolute():
        path_obj = (Path(settings.BASE_DIR) / path_obj).resolve()
    else:
        path_obj = path_obj.resolve()

    base_dir = Path(settings.BASE_DIR).resolve()
    sim_cloud_dir = (base_dir / "simulated_cloud").resolve()

    # 1. Allow files inside simulated_cloud directory
    try:
        path_obj.relative_to(sim_cloud_dir)
        return path_obj
    except ValueError:
        pass

    # 2. Allow files inside cloud environment storage directory
    if cloud_environment:
        env_dir = get_environment_storage_dir(cloud_environment)
        verify_path_safety(path_obj, env_dir)
    else:
        # Fallback: must not escape project BASE_DIR
        verify_path_safety(path_obj, base_dir)

    return path_obj


def delete_resource_file(stored_path, cloud_environment=None):
    """
    Safely removes a stored resource file if it exists.
    """
    if not stored_path:
        return

    try:
        abs_path = resolve_absolute_file_path(stored_path, cloud_environment)
        if abs_path and abs_path.exists() and abs_path.is_file():
            abs_path.unlink()
    except Exception:
        # Avoid crashing delete operation if file already missing or cleaned
        pass
