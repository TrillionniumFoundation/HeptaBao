import json, subprocess, time
repo = "TrillionniumFoundation/HeptaBao"
old_id = 49483868822
def api(path, method=None):
    cmd = ["/usr/bin/gh", "api", "repos/" + repo + "/" + path]
    if method:
        cmd += ["--method", method]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
    if p.returncode:
        print(json.dumps({"failed_endpoint": path, "method": method or "GET", "returncode": p.returncode, "stderr": p.stderr[:1200], "stdout": p.stdout[:1200]}), flush=True)
        raise SystemExit(p.returncode)
    return json.loads(p.stdout or "{}")
pr = api("pulls/179")
assert pr["head"]["sha"] == "485d27f0f24d4f41be6d93a495cdf18164f188e9", "PR head changed; no cancellation performed"
run = api("actions/runs/" + str(old_id))
assert run["head_sha"] == "f89113189ff6d245fc4d1f2298b2a78d0b8a0831"
assert run["head_branch"] == "hia/load-product-closure"
assert run["event"] == "pull_request"
jobs = api("actions/runs/" + str(old_id) + "/jobs?per_page=100")["jobs"]
by_id = {j["id"]: j for j in jobs}
for job_id in (152333754847, 152333755335):
    assert by_id[job_id]["status"] == "completed" and by_id[job_id]["conclusion"] == "cancelled"
result = {"old_run": old_id, "old_head": run["head_sha"], "current_head": pr["head"]["sha"], "before_status": run["status"], "before_conclusion": run["conclusion"], "jobs": [{k:j.get(k) for k in ("id","name","status","conclusion","runner_id")} for j in jobs], "normal_cancel_already_accepted_job": "1a278a84184-10ced-1caee", "normal_cancel_did_not_finish_run": run["status"] != "completed"}
if run["status"] != "completed":
    assert all(j["status"] == "completed" or j["id"] == 152342684569 for j in jobs), "Unexpected active job; no cancellation performed"
    result["force_cancel_response"] = api("actions/runs/" + str(old_id) + "/force-cancel", "POST")
    result["action"] = "force-cancel superseded run after ineffective normal cancellation"
else:
    result["action"] = "already terminal; no mutation"
print(json.dumps(result, sort_keys=True))
