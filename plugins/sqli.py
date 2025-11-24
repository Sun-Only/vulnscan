async def plugin(session, target):
    test = target.rstrip('/') + "?id=1'"
    try:
        async with session.get(test, timeout=5) as r:
            txt = await r.text()
            if 'sql' in txt.lower() or 'syntax' in txt.lower():
                return [{
                    'plugin': 'sqli',
                    'type': 'SQL Injection',
                    'detail': f'可能存在 SQL 注入: {test}',
                    'risk': 'High',
                }]
    except Exception:
        pass
    return []
