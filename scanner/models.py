from django.db import models

class ScanTask(models.Model):
    target = models.CharField(max_length=255)
    status = models.CharField(max_length=32, default='pending')
    created_at = models.DateTimeField(auto_now_add=True)
    result_summary = models.TextField(blank=True)

class Vulnerability(models.Model):
    task = models.ForeignKey(ScanTask, on_delete=models.CASCADE, related_name='vulns')
    plugin = models.CharField(max_length=50)
    vuln_type = models.CharField(max_length=100)
    detail = models.TextField()
    risk = models.CharField(max_length=20)
