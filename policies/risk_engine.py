def calculate_risk(time=12, location="dynamic", device=None, ip=None, context=None, user=None, resource=None, action=None, decision=None, recent_denied_count=0, is_login=False):
    """
    Evaluates contextual & behavioral factors using rule-based evaluation (PPT Slide 15):
    - Successful normal login: +0
    - Failed login: +10 risk (-10 trust)
    - Unauthorized resource request: +15 risk (-15 trust)
    - Multiple denied requests (3+ denied): +20 risk (-20 trust)
    - Sensitive resource request (High/Critical): +10 risk (-10 trust)
    - Unknown device: +15 risk (-15 trust)
    - Unusual access time (< 6h or > 22h): +10 risk (-10 trust)
    - Suspicious activity detected: +25 risk (-25 trust)
    """
    if context and isinstance(context, dict):
        time = context.get("time", time)
        location = context.get("location", location)
        device = context.get("device", device)
        ip = context.get("ip", ip)

    # Administrators / Superusers always have 0 baseline risk for administrative access
    if user and (getattr(user, 'is_superuser', False) or getattr(user, 'normalized_role', None) == 'Administrator'):
        return 0

    risk = 0

    # Base risk from user's depleted trust score (Risk = 100 - Trust Score)
    if user and getattr(user, 'is_authenticated', False) and hasattr(user, 'trust_score'):
        risk += max(0, 100 - user.trust_score)

    # 1. Unauthorized request penalty (+15)
    if decision == "DENY":
        risk += 15

    # 2. Multiple denied requests penalty (+20)
    if recent_denied_count >= 3:
        risk += 20

    # 3. Sensitive resource request (+10)
    if resource and getattr(resource, 'sensitivity', None) in ['High', 'Critical']:
        risk += 10

    # 4. Unknown device penalty (+15)
    if device in [None, "Unknown", "unknown", ""]:
        risk += 15

    # 5. Unusual access time (+10 for night/off-hours)
    try:
        hour = int(time)
        if hour < 6 or hour > 22:
            risk += 10
    except (ValueError, TypeError):
        pass

    # Cap risk between 0 and 100
    return min(max(risk, 0), 100)


def apply_trust_penalty(user, penalty):
    """
    Deducts penalty from user's trust score and syncs last_risk_score in DB (PPT Slide 15).
    """
    if user and getattr(user, 'is_authenticated', False) and hasattr(user, 'trust_score'):
        user.trust_score = max(0, user.trust_score - penalty)
        user.last_risk_score = float(min(max(100 - user.trust_score, 0), 100))
        user.save(update_fields=['trust_score', 'last_risk_score'])
        return user.trust_score
    return 100
