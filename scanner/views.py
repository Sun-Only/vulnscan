import os, json, asyncio, importlib.util, glob
import aiohttp
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.shortcuts import get_object_or_404
from .models import ScanTask, Vulnerability

BASE = os.path.dirname(os.path.dirname(__file__))
PLUGIN_DIR = os.path.join(BASE, 'plugins')
REPORTS = os.path.join(BASE, 'reports')
os.makedirs(REPORTS, exist_ok=True)

def load_plugins():
    """加载插件，返回 [{'name': 插件名, 'func': 插件函数}, ...] 结构。"""
    items = []
    for p in glob.glob(os.path.join(PLUGIN_DIR, '*.py')):
        name = os.path.basename(p)[:-3]
        if name in ('base', '__init__'):
            continue
        spec = importlib.util.spec_from_file_location(name, p)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        if hasattr(mod, 'plugin'):
            items.append({'name': name, 'func': mod.plugin})
    return items

PLUGINS = load_plugins()


async def run_plugin(plugin_def, session, target):
    """执行单个插件。plugin_def 是 {'name': name, 'func': func}."""
    return await plugin_def['func'](session, target)

async def async_scan(task_id, target):
    findings = []
    async with aiohttp.ClientSession() as session:
        for p in PLUGINS:
            try:
                res = await run_plugin(p, session, target)
                for f in res:
                    Vulnerability.objects.create(
                        task_id=task_id,
                        plugin=p['name'],  # 使用文件名作为插件标识
                        vuln_type=f['type'],
                        detail=f['detail'],
                        risk=f['risk'],
                    )
                    # 把插件名也合并进返回结果，方便前端展示
                    findings.append({**f, 'plugin': p['name']})
            except Exception:
                pass
    ScanTask.objects.filter(id=task_id).update(
        status='done',
        result_summary=f'{len(findings)} vulns'
    )
    return findings

def schedule(task_id, target):
    import threading
    def worker():
        ScanTask.objects.filter(id=task_id).update(status='running')
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        loop.run_until_complete(async_scan(task_id, target))
    threading.Thread(target=worker, daemon=True).start()

@csrf_exempt
def create_scan(request):
    if request.method != 'POST':
        return JsonResponse({'error': 'POST only'}, status=405)
    data = json.loads(request.body or '{}')
    if 'target' not in data:
        return JsonResponse({'error': 'missing target'}, status=400)
    task = ScanTask.objects.create(target=data['target'])
    schedule(task.id, task.target)
    return JsonResponse({'task_id': task.id})

def task_detail(request, pk):
    task = get_object_or_404(ScanTask, pk=pk)
    vulns = list(task.vulns.values())
    return JsonResponse({
        'task': task.id,
        'target': task.target,
        'status': task.status,
        'vulns': vulns,
    })

def plugins(request):
    # 返回插件“名字”（文件名），例如 ['sqli', 'xss', 'dirscan', ...]
    return JsonResponse([p['name'] for p in PLUGINS], safe=False)
