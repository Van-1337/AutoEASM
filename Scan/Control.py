from Global import Flags, Domains
import Global
import sys
import threading
import time

from Scan.CommandRun import check_installed_tools
from Scan.Helpers import create_run_directory, get_domains_for_enumeration, mark_stage, debug_handoff
from Scan.Discovery import launch_subfinder_dnsx_naabu, launch_httpx, check_dns_wildcards
from Scan.Crawl import launch_katana, launch_uro, delete_assets_with_waf, delete_urls_with_waf, check_social_networks
from Scan.HostChecks import launch_waf_bypass, launch_hidden_hosts_scan, send_urls_to_burp
from Scan.SecurityTrails import launch_securitytrails_scan
from Scan.Postleaks import launch_postleaks, set_postleaks_waiting
from Scan.Leakix import check_leakix
from Scan.Qualys import sync_qualys_was
from Scan.SecurityAgent import sync_security_agent
from Scan.NucleiScan import launch_nuclei, check_subdomains_takeover
from Scan.Fuzzing import launch_feroxbuster, launch_byp4xx
from Scan.DependencyCheck import collect_dependency_files, analyze_dependency_files


def _stage(stage_id, enabled, func, forwarded=None, label=""):
    if not enabled:
        mark_stage(stage_id, "skip")
        return
    mark_stage(stage_id, "start")
    func()
    rows = forwarded() if callable(forwarded) else forwarded
    if rows is not None:
        debug_handoff(stage_id, rows, label)
    mark_stage(stage_id, "done")


def scanning():
    try:
        Global.DebugStages.clear()
        wildcard_thread = None
        mark_stage("tools", "start")
        if '-ds' not in Flags and '-i' not in Flags:  # Needs only the system DNS resolver, so it runs while the utilities are being checked
            wildcard_thread = threading.Thread(target=check_dns_wildcards, name="WildcardCheckThread", daemon=True)
            wildcard_thread.start()
        if check_installed_tools() != 0:
            print("[e] Not all required utilities are installed. Terminating.")
            sys.exit(1)
        if wildcard_thread:
            wildcard_thread.join()
        mark_stage("tools", "done")
        print("[N] Note: you can stop any current check with Ctrl+C")
        Global.RunDir = create_run_directory(Domains[0])
        print(f"[*] Logs and temporary files for this run will be stored in: {Global.RunDir}")
        mark_stage("discover", "start")
        if '-ds' in Flags or '-i' in Flags or not get_domains_for_enumeration():  # Nothing left to enumerate => scan the root domains only
            launch_subfinder_dnsx_naabu(scan_subdomains=False)
        else:
            launch_subfinder_dnsx_naabu(scan_subdomains=True)
            try:
                launch_subfinder_dnsx_naabu(scan_subdomains=False, console_output=False)  # Fixing strange Naabu bug where a root domain
                # is not in the results when there are a lot of subdomains with it. When the bug is fixed, just remove this line
            except SystemExit:
                pass  # This supplementary run can fail (e.g. naabu "no valid ipv4 or ipv6 targets") without aborting the scan
        debug_handoff("discover", Global.Services, "open services passed to HTTP probing")
        mark_stage("discover", "done")
        if '-dp' not in Flags and '-i' not in Flags:
            mark_stage("postman", "start")
            postleaks_thread = threading.Thread(target=launch_postleaks, name="PostleaksThread", daemon=True)
            postleaks_thread.start()
            time.sleep(1)  # To avoid problems with console output
        else:
            mark_stage("postman", "skip")
        _stage("http", True, launch_httpx, lambda: Global.HTTPAssets, "live sites passed on")
        _stage("waf", True, delete_assets_with_waf, lambda: list(Global.AssetsWithWAF), "hosts moved behind a WAF")
        if '-dc' not in Flags:
            amount_of_processed_domains = len(Global.HTTPAssets)
            mark_stage("crawl", "start")
            launch_katana()
            launch_uro()
            delete_assets_with_waf(amount_of_processed_domains)  # Again because Katana can add some new domains
            delete_urls_with_waf()  # And add them to URLsWithWAF
            debug_handoff("crawl", Global.CrawledURLs, "URLs passed to Nuclei DAST and the dependency check")
            mark_stage("crawl", "done")
        else:
            Global.CrawledURLs = Global.HTTPAssets
            delete_urls_with_waf()
            mark_stage("crawl", "skip")
        dep_thread = None
        if '-dcf' not in Flags:
            mark_stage("deps", "start")
            collect_dependency_files()
            dep_thread = threading.Thread(target=analyze_dependency_files, name="DependencyCheckThread", daemon=True)
            dep_thread.start()
        else:
            mark_stage("deps", "skip")
        _stage("wafbypass", '-dw' not in Flags, launch_waf_bypass, lambda: Global.WAFBypassHosts, "WAF bypass hits")
        _stage("inactive", '-di' not in Flags, launch_hidden_hosts_scan, lambda: Global.InactiveHostsAccess, "inactive hosts reached")
        _stage("history", '-dst' not in Flags, launch_securitytrails_scan, lambda: Global.WAFBypassHosts, "host-header hits after SecurityTrails")
        if '-dl' not in Flags:
            mark_stage("leakix", "start")
            leakix_thread = threading.Thread(target=check_leakix, name="LeakixThread", daemon=True)
            leakix_thread.start()
            time.sleep(1)  # To avoid problems with console output
        else:
            mark_stage("leakix", "skip")
        if '-q' in Flags:
            mark_stage("qualys", "start")
            qualys_thread = threading.Thread(target=sync_qualys_was, name="QualysThread", daemon=True)
            qualys_thread.start()
            time.sleep(1)  # To avoid problems with console output
        else:
            mark_stage("qualys", "skip")
        if '-asa' in Flags:
            mark_stage("securityagent", "start")
            security_agent_thread = threading.Thread(target=sync_security_agent, name="SecurityAgentThread", daemon=True)
            security_agent_thread.start()
            time.sleep(1)  # To avoid problems with console output
        else:
            mark_stage("securityagent", "skip")
        if '-ba' in Flags or '-bw' in Flags or '-bf' in Flags:
            mark_stage("burp", "start")
            burp_sending_thread = threading.Thread(target=send_urls_to_burp, name="BurpSendingThread", daemon=True)
            burp_sending_thread.start()
            time.sleep(1)  # To avoid problems with console output
        else:
            mark_stage("burp", "skip")
        if '-dm' not in Flags:
            mark_stage("social", "start")
            social_networks_thread = threading.Thread(target=check_social_networks, name="CheckSocialNetworksThread", daemon=True)
            social_networks_thread.start()
            time.sleep(1)  # To avoid problems with console output
        else:
            mark_stage("social", "skip")
        _stage("takeover", '-dt' not in Flags and bool(Global.RawSubdomains), check_subdomains_takeover,
               lambda: [item for items in Global.NucleiTakeoverFindings.values() for item in items], "takeover findings")
        _stage("nuclei", '-dn' not in Flags, launch_nuclei,
               lambda: [item for items in Global.NucleiFindings.values() for item in items], "main Nuclei findings")
        _stage("fuzz", '-df' not in Flags, launch_feroxbuster,
               lambda: [url for urls in Global.FuzzedDirectories.values() for url in urls], "directories passed to the 403 bypass")
        _stage("bypass", '-db' not in Flags, launch_byp4xx, lambda: Global.Byp4xxResult, "403/401 bypass results")

        if 'postleaks_thread' in locals():
            if postleaks_thread.is_alive():
                print("[*] Waiting until postleaks finishes working...")
                set_postleaks_waiting(True)
                postleaks_thread.join()
            debug_handoff("postman", [f"{key}: {len(lines)} lines" for key, lines in Global.PostleaksResult.items()], "Postman keywords")
            mark_stage("postman", "done")
        if 'burp_sending_thread' in locals():
            if burp_sending_thread.is_alive():
                print("[*] Waiting until all requests sending to Burp...")
                try:
                    while burp_sending_thread.is_alive():
                        burp_sending_thread.join(timeout=1)
                except KeyboardInterrupt:
                    print("[*] Finishing sending requests to Burp...")
            mark_stage("burp", "done")
        if 'leakix_thread' in locals():
            if leakix_thread.is_alive():
                print("[*] Waiting until leakix information collection finishes...")
                try:
                    while leakix_thread.is_alive():
                        leakix_thread.join(timeout=1)
                except KeyboardInterrupt:
                    print("[*] Finishing leakix check...")
            debug_handoff("leakix", [f"{item.event_source} {item.url}" for item in Global.LeakixFindings], "LeakIX findings")
            mark_stage("leakix", "done")
        if 'qualys_thread' in locals():
            if qualys_thread.is_alive():
                print("[*] Waiting until Qualys WAS sync finishes...")
                try:
                    while qualys_thread.is_alive():
                        qualys_thread.join(timeout=1)
                except KeyboardInterrupt:
                    print("[*] Finishing Qualys WAS sync...")
            debug_handoff("qualys", [f"{item.action}: {item.host}" for item in Global.QualysWASResults], "Qualys actions")
            mark_stage("qualys", "done")
        if 'security_agent_thread' in locals():
            if security_agent_thread.is_alive():
                print("[*] Waiting until AWS Security Agent sync finishes...")
                try:
                    while security_agent_thread.is_alive():
                        security_agent_thread.join(timeout=1)
                except KeyboardInterrupt:
                    print("[*] Finishing AWS Security Agent sync...")
            debug_handoff("securityagent", [f"{item.action}: {item.host}" for item in Global.SecurityAgentResults], "Security Agent actions")
            mark_stage("securityagent", "done")
        if 'social_networks_thread' in locals():
            if social_networks_thread.is_alive():
                print("[*] Waiting until social media takeover checks finishes...")
                try:
                    while social_networks_thread.is_alive():
                        social_networks_thread.join(timeout=1)
                except KeyboardInterrupt:
                    print("[*] Finishing social networks check...")
            debug_handoff("social", [f"{page} -> {link}" for page, link in Global.NotExistingSocialMediaLinks], "unregistered social links")
            mark_stage("social", "done")
        if dep_thread is not None:
            if dep_thread.is_alive():
                print("[*] Waiting until dependency check finishes...")
                try:
                    while dep_thread.is_alive():
                        dep_thread.join(timeout=1)
                except KeyboardInterrupt:
                    print("[*] Finishing dependency check...")
            debug_handoff("deps", Global.DepExposedFiles, "exposed dependency files")
            mark_stage("deps", "done")
    except KeyboardInterrupt:
        print("[!] Ctrl+C detected, exiting...")
        sys.exit(1)
