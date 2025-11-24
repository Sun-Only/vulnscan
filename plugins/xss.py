async def plugin(session, target):
    payload = "<script>alert(1)</script>"
    sep = '&' if '?' in target else '?'
    test = target.rstrip('/') + f"{sep}q={payload}"
    try:
        async with session.get(test, timeout=5) as r:
            txt = await r.text()
            if payload in txt:
                return [{
                    'plugin': 'xss',
                    'type': 'Reflected XSS',
                    'detail': f'发现反射型 XSS: {test}',
                    'risk': 'Medium',
                }]
    except Exception:
        pass
    return []
