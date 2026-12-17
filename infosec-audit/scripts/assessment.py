from collections import Counter


def score(profile, checks):
    counts = Counter()
    blockers, gaps, reasons = [], [], []
    for name, rule in profile.items():
        check = checks.get(name, {})
        state = check.get('state', 'unknown')
        counts[state] += 1
        if any(item['risk'] in ('high', 'critical') for item in check.get('issues', [])):
            blockers.append(f'{name} — высокий или критический риск')
        if rule['required']:
            if state == 'fail':
                blockers.append(f'{name} — обязательное требование нарушено')
            if state == 'unknown':
                gaps.append(f'{name} — нужны доказательства')
    total = len(profile) - counts['na']
    passed = counts['pass']
    if not total:
        gaps.append('Нет применимых требований')
    elif passed * 100 < total * 80:
        reasons.append('Выполнение ниже 80%')
    verdict = 'hold' if blockers else 'incomplete' if gaps else 'hold' if reasons else 'ready'
    return dict(total=total, passed=passed, failed=counts['fail'], unknown=counts['unknown'],
                coverage=(total-counts['unknown'])*100//total if total else None,
                score=passed*100//total if total else None, verdict=verdict,
                reasons=blockers+gaps+reasons)


PRIORITY = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3}
RECOVERY = {
    'network': 'Сохранить резервный вход и восстановить проверенные правила через консоль',
    'ports': 'Восстановить связь доверенных клиентов через закрытую сеть',
    'secrets': 'Переключить клиентов на резервный новый ключ. Скомпрометированный ключ не возвращать',
    'npm': 'Вернуть проверенную сборку с компенсирующими ограничениями',
    'software': 'Вернуть проверенную сборку с резервной конфигурацией и ограничить доступ',
    'restore': 'Удалить тестовую копию, сохранить исходную резервную копию отдельно',
}


def plan(profile, checks):
    rows = []
    for key, check in checks.items():
        rule = profile[key]
        for finding in check['issues']:
            risk = finding['risk']
            urgent = risk in ('high', 'critical')
            base = dict(rule=key, target=finding['target'], risk=risk, verify=rule['title'],
                        rollback=RECOVERY.get(key, 'Восстановить последнюю проверенную конфигурацию и проверить доступ'))
            if key in ('npm','software'):
                base['verify'] = ('Сверить фактическую сборку с бюллетенем и повторить аудит для '+
                                  finding['target'].rsplit('#',1)[-1])
            if urgent:
                action = ('Защитить доступ к ключу и подготовить замену' if key == 'secrets' else
                          'До исправления ограничить доступ к компоненту, сохранить канал управления')
                rows.append(dict(base, stage=1, prerequisite='Подтвердить затронутые сервисы и владельца',
                                 action=action))
            rows.append(dict(base, stage=2 if urgent or rule['required'] else 3,
                             prerequisite='Проверить временные ограничения и резервную копию' if urgent
                             else 'Проверить совместимость в тестовой среде',
                             action=finding['action']))
        for gap in dict.fromkeys(check['missing']):
            rows.append(dict(stage=2 if rule['required'] else 3, rule=key, risk='unknown', target=key,
                             prerequisite='Сверить границы среды', action=gap,
                             rollback='Сбор только для чтения', verify=rule['title']))
    rows.sort(key=lambda row: (row['stage'], PRIORITY.get(row['risk'], 4)))
    rows.append(dict(stage=4, rule='recheck', target='проект и деплой', risk='unknown',
                     prerequisite='Подтвердить применение изменений в той же среде',
                     action='Повторить аудит и сравнить с прошлым отчётом',
                     rollback='При регрессии вернуться к проверенной сборке в изолированной среде',
                     verify='Устранение подтверждено, новых блокирующих рисков нет'))
    return rows
