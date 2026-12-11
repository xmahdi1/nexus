#!/usr/bin/env python3
"""Owns a temporary DB/config and local listener; never reads a deployment .env.
Usage: python3 scripts/browser_lab.py /tmp/nexus-phase1-audit
Requires scripts/requirements-ci.txt and the pinned frontend Playwright install.
"""

import base64
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.request
import bcrypt

root = Path(__file__).resolve().parent.parent
binary = Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory(prefix="nexus-browser-lab-") as directory:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    password = "Browser fixture password only"
    env = {k: v for k, v in os.environ.items() if not k.startswith("NEXUS_")}
    env.update(
        {
            name: os.environ[name]
            for name in ("NEXUS_BROWSER_EXECUTABLE", "NEXUS_BROWSER_SANDBOX")
            if name in os.environ
        }
    )
    env.update(
        NEXUS_DB_PATH=directory + "/fixture.db",
        NEXUS_PORT=str(port),
        NEXUS_BIND_ADDRESS="127.0.0.1",
        NEXUS_PASSWORD_HASH=bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=4)).decode(),
        NEXUS_TOTP_ENABLED="false",
        NEXUS_TRUST_PROXY="false",
        NEXUS_LAB_PASSWORD=password,
        NEXUS_LAB_BACKUP_REPOSITORY=directory + "/repository",
        NEXUS_LAB_URL=f"http://127.0.0.1:{port}",
    )
    # Generate encryption material at runtime rather than embedding a test key.
    env["NEXUS_ENCRYPTION_KEY"] = base64.b64encode(os.urandom(32)).decode()

    for args in [
        ("db-migrate", env["NEXUS_DB_PATH"]),
        ("owner-bootstrap", "--from-env", "owner"),
        ("owner-activate", "owner"),
    ]:
        subprocess.run(
            [str(binary), *args], env=env, cwd=directory, check=True, stdout=subprocess.DEVNULL
        )
    with sqlite3.connect(env["NEXUS_DB_PATH"]) as db:
        db.execute(
            "UPDATE tool_settings SET revision=revision+1,overrides=? WHERE id=1",
            (
                json.dumps(
                    {
                        "ansible": True,
                        "github": True,
                        "backups": True,
                        "vault": True,
                        "inventory": True,
                        "jobSupervision": True,
                        "operationSupervision": False,
                    }
                ),
            ),
        )
        for target in ["dev", "prod"]:
            db.execute(
                "INSERT INTO servers(id,name,host,port,username) VALUES(?,?,?,1,'fixture')",
                (target, "Fixture " + target, "127.0.0.1"),
            )
        db.execute(
            "INSERT INTO deployed_apps(id,server_id,name,compose_path) VALUES('browser-compose','dev','Offline Compose fixture','/opt/nexus-apps/browser-compose')"
        )
        actor = db.execute("SELECT id FROM users WHERE username='owner'").fetchone()[0]
        reviewer = "browser-delivery-reviewer"
        db.execute(
            "INSERT INTO users(id,username,display_name,password_hash,status,created_at,updated_at) VALUES(?,'delivery-reviewer','Delivery reviewer',?,'active',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)",
            (reviewer, env["NEXUS_PASSWORD_HASH"]),
        )
        db.execute(
            "INSERT INTO account_admissions(user_id,source,admitted_at) VALUES(?,'invitation',CURRENT_TIMESTAMP)",
            (reviewer,),
        )
        db.execute("INSERT INTO auth_credentials(user_id) VALUES(?)", (reviewer,))
        db.execute("INSERT INTO roles(id,name) VALUES('delivery-reviewer','Delivery reviewer')")
        db.executemany(
            "INSERT INTO role_permissions(role_id,permission_key) VALUES('delivery-reviewer',?)",
            [
                (permission,)
                for permission in ("servers.read", "deployments.read", "deployments.approve")
            ],
        )
        db.execute(
            "INSERT INTO role_grants(id,principal_id,principal_kind,role_id,scope_type,scope_id,created_by,created_at) VALUES('browser-delivery-review',?,'user','delivery-reviewer','server','dev',?,CURRENT_TIMESTAMP)",
            (reviewer, actor),
        )
        db.execute(
            "INSERT INTO role_grants(id,principal_id,principal_kind,role_id,scope_type,scope_id,created_by,created_at) VALUES('browser-nexus-backups',?,'user','nexus-backup-administrator','global','',?,CURRENT_TIMESTAMP)",
            (actor, actor),
        )
        for role in (
            "ansible-inventory",
            "ansible-environment",
            "github-runners",
            "github-actions-reader",
            "github-workflow-editor",
        ):
            db.execute(
                "INSERT INTO role_grants(id,principal_id,principal_kind,role_id,scope_type,scope_id,created_by,created_at) VALUES(?,?,'user',?,'server','dev',?,CURRENT_TIMESTAMP)",
                ("browser-" + role, actor, role, actor),
            )
        db.execute(
            "INSERT INTO servers(id,name,host,port,username) VALUES('controller','Ansible controller','127.0.0.1',1,'root')"
        )
        for role in (
            "backup-administrator",
            "backup-retention-manager",
            "ansible-projects",
            "ansible-scheduler",
            "ansible-executor",
            "secret-reader",
            "ansible-environment",
            "github-connections",
            "github-actions-reader",
            "github-actions-dispatcher",
            "github-actions-controller",
            "github-actions-logs",
            "github-actions-artifacts",
            "github-provider-runners-reader",
            "github-provider-runners-manager",
            "github-workflow-reader",
            "github-workflow-editor",
            "github-webhooks",
            "github-org-connections",
            "github-org-runners-manager",
            "github-org-runners-enroller",
            "github-projects-reader",
        ):
            db.execute(
                "INSERT INTO role_grants(id,principal_id,principal_kind,role_id,scope_type,scope_id,created_by,created_at) VALUES(?,?,'user',?,'server','controller',?,CURRENT_TIMESTAMP)",
                ("browser-controller-" + role, actor, role, actor),
            )
        db.execute(
            "INSERT INTO github_connections(id,server_id,owner,name,repository_id,client_id,installation_id,config_enc,created_by,created_at)VALUES(?,'controller','fixture','repository',123,'Iv1.fixture',42,'',?,CURRENT_TIMESTAMP)",
            ("d" * 32, actor),
        )
        db.execute(
            "INSERT INTO ansible_projects(id,server_id,name,created_by,created_at)VALUES(?,'controller',?,?,CURRENT_TIMESTAMP)",
            ("8" * 32, 'Repository import <img src=x onerror="window.explorerXSS=true">', actor),
        )
        db.execute(
            "INSERT INTO ansible_revisions(id,project_id,server_id,digest,bundle_enc,created_by,created_at,source_connection_id,source_repository_id,source_commit_sha)VALUES(?,?,'controller','fixture','',?,CURRENT_TIMESTAMP,?,123,?)",
            ("9" * 32, "8" * 32, actor, "d" * 32, "c" * 40),
        )
        db.execute(
            "INSERT INTO github_organizations(id,server_id,login,organization_id,client_id,installation_id,config_enc,created_by,created_at)VALUES(?,'controller','fixture-org',777,'Iv1.fixture',42,'',?,CURRENT_TIMESTAMP)",
            ("e" * 32, actor),
        )
        db.execute(
            "INSERT INTO server_groups(id,name,created_at) VALUES('automation','Automation fixture',CURRENT_TIMESTAMP)"
        )
        db.execute(
            "INSERT INTO server_group_members(group_id,server_id) VALUES('automation','dev'),('automation','prod')"
        )
        db.execute(
            "INSERT INTO discovery_runs(id,server_id,actor_id,status,started_at,finished_at,warning) VALUES('explorer-run','dev',?,'partial',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,'Fixture proxy source unavailable')",
            (actor,),
        )
        db.execute(
            "INSERT INTO inventory_collection_sources(run_id,source,server_id,status,collected_at) VALUES('explorer-run','services','dev','ok',CURRENT_TIMESTAMP),('explorer-run','nginx','dev','unavailable',CURRENT_TIMESTAMP)"
        )
        for index in range(105):
            resource_id = f"{index + 1:064x}"
            name = (
                '<img src=x onerror="window.explorerXSS=true">'
                if index == 0
                else f"demo-{index:03d}.service"
            )
            db.execute(
                "INSERT INTO inventory_resources(id,server_id,kind,natural_key,display_name,source,fingerprint,first_seen_at,last_seen_at,last_verified_at,data_state,last_run_id) VALUES(?,'dev','service',?,?,'services','fixture',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,datetime('now',?), 'fresh','explorer-run')",
                (resource_id, str(index), name, "-1 hour" if index == 0 else "+0 seconds"),
            )
            db.execute(
                "INSERT INTO inventory_services(resource_id,unit,load,active,sub) VALUES(?,?,'loaded','active','running')",
                (resource_id, name),
            )
        db.execute(
            "INSERT INTO inventory_relationships(id,server_id,source_id,target_id,kind,source,first_seen_at,last_verified_at,data_state,last_run_id) VALUES(?,'dev',?,?,'observed-dependency','services',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,'fresh','explorer-run')",
            ("f" * 64, f"{1:064x}", f"{105:064x}"),
        )
        volume, consumer = "e" * 64, "d" * 64
        db.execute(
            "INSERT INTO discovery_runs(id,server_id,actor_id,status,started_at,finished_at,warning)VALUES('impact-previous','prod',?,'succeeded',datetime('now','-1 hour'),datetime('now','-1 hour'),'')",
            (actor,),
        )
        db.execute(
            "INSERT INTO inventory_collection_sources(run_id,source,server_id,status,collected_at)VALUES('impact-previous','docker','prod','ok',datetime('now','-1 hour')),('impact-previous','docker-volume','prod','ok',datetime('now','-1 hour'))"
        )
        db.execute(
            "INSERT INTO discovery_runs(id,server_id,actor_id,status,started_at,finished_at,warning)VALUES('impact-run','prod',?,'partial',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,'Fixture volume collector unavailable')",
            (actor,),
        )
        for resource, kind, name, source in [
            (volume, "docker_volume", "fixture-data", "docker-volume"),
            (consumer, "container", "fixture-database", "docker"),
        ]:
            db.execute(
                "INSERT INTO inventory_resources(id,server_id,kind,natural_key,display_name,source,fingerprint,first_seen_at,last_seen_at,last_verified_at,data_state,last_run_id)VALUES(?,'prod',?,?,?,?,'fixture',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,'fresh','impact-run')",
                (resource, kind, resource, name, source),
            )
        db.execute(
            "UPDATE inventory_resources SET data_state='stale',last_verified_at=datetime('now','-1 hour'),last_run_id='impact-previous' WHERE id=?",
            (volume,),
        )
        db.execute(
            "INSERT INTO inventory_docker_volumes(resource_id,name,driver,scope)VALUES(?,'fixture-data','local','local')",
            (volume,),
        )
        db.execute(
            "INSERT INTO inventory_containers(resource_id,engine_id,image,state,image_id,health,compose_project)VALUES(?,?,'postgres:fixture','running','','healthy','')",
            (consumer, "a" * 64),
        )
        db.execute(
            "INSERT INTO inventory_relationships(id,server_id,source_id,target_id,kind,source,first_seen_at,last_verified_at,data_state,last_run_id)VALUES(?,'prod',?,?,'mounts_volume','docker',CURRENT_TIMESTAMP,datetime('now','-1 hour'),'stale','impact-previous')",
            ("e" * 63 + "1", consumer, volume),
        )
        db.execute(
            "INSERT INTO inventory_collection_sources(run_id,source,server_id,status,collected_at)VALUES('impact-run','docker','prod','ok',CURRENT_TIMESTAMP),('impact-run','docker-volume','prod','unavailable',CURRENT_TIMESTAMP)"
        )
        gateway, gateway_route = "7" * 64, "8" * 64
        for resource, kind, name in [
            (gateway, "gateway_address", "192.0.2.1 via eth0 (IPv4 route)"),
            (gateway_route, "route", "0.0.0.0/0"),
        ]:
            db.execute(
                "INSERT INTO inventory_resources(id,server_id,kind,natural_key,display_name,source,fingerprint,first_seen_at,last_seen_at,last_verified_at,data_state,last_run_id)VALUES(?,'prod',?,?,?,'ip-route-v4','fixture',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,'fresh','topology-run')",
                (resource, kind, resource, name),
            )
        db.execute(
            "INSERT INTO inventory_gateway_addresses(resource_id,interface_name,address,route_family)VALUES(?,'eth0','192.0.2.1',4)",
            (gateway,),
        )
        db.execute(
            "INSERT INTO inventory_routes(resource_id,destination,gateway,interface_name,family,metric,type,weight,next_hop_id)VALUES(?,'0.0.0.0/0','192.0.2.1','eth0',4,100,'unicast',0,0)",
            (gateway_route,),
        )
        db.execute(
            "INSERT INTO discovery_runs(id,server_id,actor_id,status,started_at,finished_at,warning)VALUES('topology-run','prod',?,'partial',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,'Fixture volume source unavailable')",
            (actor,),
        )
        db.execute(
            "INSERT INTO inventory_collection_sources(run_id,source,server_id,status,collected_at)VALUES('topology-run','ip-route-v4','prod','ok',CURRENT_TIMESTAMP),('topology-run','ip-route-v6','prod','ok',CURRENT_TIMESTAMP)"
        )
        db.execute(
            "INSERT INTO inventory_relationships(id,server_id,source_id,target_id,kind,source,first_seen_at,last_verified_at,data_state,last_run_id)VALUES(?,'prod',?,?,'uses_gateway','ip-route-v4',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,'fresh','topology-run')",
            ("6" * 64, gateway_route, gateway),
        )
        upstream, proxy_route = "9" * 64, "a1" * 32
        for resource, kind, name in [
            (upstream, "proxy_upstream", "nginx upstream http://backend.example.test:8080"),
            (proxy_route, "proxy_route", "app.example.test:443/"),
        ]:
            db.execute(
                "INSERT INTO inventory_resources(id,server_id,kind,natural_key,display_name,source,fingerprint,first_seen_at,last_seen_at,last_verified_at,data_state,last_run_id)VALUES(?,'prod',?,?,?,'nginx-config','fixture',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,'fresh','topology-run')",
                (resource, kind, resource, name),
            )
        db.execute(
            "INSERT INTO inventory_proxy_upstreams(resource_id,engine,address)VALUES(?,'nginx','http://backend.example.test:8080')",
            (upstream,),
        )
        db.execute(
            "INSERT INTO inventory_proxy_routes(resource_id,engine,host,path,match_kind,port,tls,upstreams)VALUES(?,'nginx','app.example.test','/','prefix',443,1,?)",
            (proxy_route, '["http://backend.example.test:8080"]'),
        )
        db.execute(
            "INSERT INTO inventory_collection_sources(run_id,source,server_id,status,collected_at)VALUES('topology-run','nginx-config','prod','ok',CURRENT_TIMESTAMP)"
        )
        db.execute(
            "INSERT INTO inventory_relationships(id,server_id,source_id,target_id,kind,source,first_seen_at,last_verified_at,data_state,last_run_id)VALUES(?,'prod',?,?,'uses_configured_upstream','nginx-config',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,'fresh','topology-run')",
            ("a2" * 32, proxy_route, upstream),
        )
        project, network = "a3" * 32, "a4" * 32
        for resource, kind, name, source in [
            (project, "compose_project", "calendar", "docker"),
            (network, "docker_network", "calendar-network", "docker-network"),
        ]:
            db.execute(
                "INSERT INTO inventory_resources(id,server_id,kind,natural_key,display_name,source,fingerprint,first_seen_at,last_seen_at,last_verified_at,data_state,last_run_id)VALUES(?,'prod',?,?,?,?,'fixture',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,'fresh','impact-run')",
                (resource, kind, resource, name, source),
            )
        db.execute(
            "INSERT INTO inventory_compose_projects(resource_id,name)VALUES(?,'calendar')",
            (project,),
        )
        db.execute(
            "INSERT INTO inventory_docker_networks(resource_id,engine_id,name,driver,scope)VALUES(?,?,'calendar-network','bridge','local')",
            (network, "b" * 64),
        )
        db.execute(
            "UPDATE inventory_containers SET compose_project='calendar' WHERE resource_id=?",
            (consumer,),
        )
        for link, target, kind in [
            ("a5" * 32, project, "belongs_to_project"),
            ("a6" * 32, network, "attached_to_network"),
        ]:
            db.execute(
                "INSERT INTO inventory_relationships(id,server_id,source_id,target_id,kind,source,first_seen_at,last_verified_at,data_state,last_run_id)VALUES(?,'prod',?, ?,?,'docker',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,'fresh','impact-run')",
                (link, consumer, target, kind),
            )
    with open(directory + "/server.log", "w") as log:
        process = subprocess.Popen([str(binary)], env=env, cwd=directory, stdout=log, stderr=log)
        try:
            for _ in range(100):
                try:
                    urllib.request.urlopen(env["NEXUS_LAB_URL"] + "/health/ready", timeout=1)
                    break
                except Exception:
                    time.sleep(0.1)
            else:
                raise RuntimeError("fixture listener did not start")
            with sqlite3.connect(env["NEXUS_DB_PATH"]) as db:
                original_tools = db.execute(
                    "SELECT revision,overrides,updated_by,updated_at FROM tool_settings WHERE id=1"
                ).fetchone()
            try:
                subprocess.run(
                    ["node", str(root / "scripts/tool_settings_browser_smoke.mjs")],
                    env=env,
                    cwd=directory,
                    check=True,
                )
            finally:
                with sqlite3.connect(env["NEXUS_DB_PATH"]) as db:
                    db.execute(
                        "UPDATE tool_settings SET revision=?,overrides=?,updated_by=?,updated_at=? WHERE id=1",
                        original_tools,
                    )
            subprocess.run(
                ["node", str(root / "scripts/explorer_browser_smoke.mjs")],
                env=env,
                cwd=directory,
                check=True,
            )
            subprocess.run(
                ["node", str(root / "scripts/backups_browser_smoke.mjs")],
                env=env,
                cwd=directory,
                check=True,
            )
            # The general suite verifies that unrelated roles do not implicitly
            # reveal secrets. Remove this suite's explicit backup-only grants.
            with sqlite3.connect(env["NEXUS_DB_PATH"]) as db:
                db.execute(
                    "DELETE FROM role_grants WHERE id IN ('browser-nexus-backups','browser-controller-backup-administrator','browser-controller-backup-retention-manager')"
                )
            subprocess.run(
                ["node", str(root / "scripts/browser_smoke.mjs")],
                env=env,
                cwd=directory,
                check=True,
            )
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
