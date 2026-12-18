def result(issues=(), missing=(), observations=(), excluded=None):
    state = 'fail' if issues else 'unknown' if missing else 'na' if excluded else 'pass'
    return dict(state=state, issues=list(issues), missing=list(missing),
                observations=list(observations), excluded=excluded if state == 'na' else None)


def issue(target, risk, detail, action, confidence='high'):
    return dict(target=target, risk=risk, detail=detail, action=action, confidence=confidence)
