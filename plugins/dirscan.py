common_paths = [
    'admin', 'login', 'manage', 'backup', 'uploads', 'phpmyadmin',
]

async def plugin(session, target):
    base = target.rstrip('/')
    findings = []
    for p in common_paths:
        url = base + '/' + p
        try:
            async with session.get(url, timeout=5, allow_redirects=False) as r:
                if r.status in (200, 301, 302, 401, 403):
                    findings.append({
                        'plugin': 'dirscan',
                        'type': 'Sensitive Directory',
                        'detail': f'目录 {url} 可访问，状态码 {r.status}',
                        'risk': 'Medium',
                    })
        except Exception:
            continue
    return findings
