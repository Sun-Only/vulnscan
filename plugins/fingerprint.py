# 为避免依赖 bs4，这里不导入真实 BeautifulSoup
BeautifulSoup = None  # 占位变量，保持语法合法


async def plugin(session, target):
    info = []
    try:
        async with session.get(target, timeout=5) as r:
            headers = r.headers
            server = headers.get('Server', 'Unknown')
            powered = headers.get('X-Powered-By', 'Unknown')
            text = await r.text()
            title = 'Unknown'
            start = text.lower().find('<title>')
            end = text.lower().find('</title>')
            if start != -1 and end != -1 and end > start:
                title = text[start + 7:end].strip()
            detail = f"Server={server}; X-Powered-By={powered}; Title={title}"
            info.append({
                'plugin': 'fingerprint',
                'type': 'Fingerprint',
                'detail': detail,
                'risk': 'Info',
            })
    except Exception:
        pass
    return info
