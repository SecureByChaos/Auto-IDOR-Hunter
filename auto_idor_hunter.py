# -*- coding: utf-8 -*-
from burp import IBurpExtender, IHttpListener, IScanIssue
import threading
import time
import re
import json
import copy

# ==========================================
# THE HUNTER CONFIGURATION MATRIX
# Toggle features on/off based on your target
# ==========================================
CONFIG = {
    "test_strategies": {
        "sequential": True,           
        "edge_cases": ["0", "1", "-1"], 
        "admin_ids": ["admin", "root", "system"], 
        "uuid_downgrade": True        
    },
    "target_parameters": [
        "id", "user", "account", "project", "order", "doc", "profile"
    ],
    "stealth_mode": {
        "enable_deduplication": True, # Prevents fuzzing the exact same endpoint twice
        "delay_seconds": 0.5          # Wait half a second between requests to avoid WAF blocks
    }
}

class BurpExtender(IBurpExtender, IHttpListener):
    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        
        # Pro-Level Stealth Memory
        self.fuzzed_endpoints = set()
        self.lock = threading.Lock()
        
        callbacks.setExtensionName("Ultimate IDOR & BOLA Fuzzer")
        callbacks.registerHttpListener(self)
        print("Ultimate IDOR & BOLA Fuzzer loaded! Stealth Mode, Deduplication, and Delay Active.")
        
    def processHttpMessage(self, toolFlag, messageIsRequest, messageInfo):
        if messageIsRequest: return
            
        requestInfo = self._helpers.analyzeRequest(messageInfo)
        if not self._callbacks.isInScope(requestInfo.getUrl()): return
            
        responseBytes = messageInfo.getResponse()
        if not responseBytes: return
            
        responseInfo = self._helpers.analyzeResponse(responseBytes)
        statusCode = responseInfo.getStatusCode()
        
        if statusCode < 200 or statusCode >= 300: return
            
        originalBodySize = len(responseBytes) - responseInfo.getBodyOffset()
        requestBytes = messageInfo.getRequest()
        
        # Spin off background thread
        t = threading.Thread(target=self.fuzz_request, args=(messageInfo, requestInfo.getUrl(), requestBytes, originalBodySize, requestInfo))
        t.start()

    def fuzz_request(self, messageInfo, url, requestBytes, originalBodySize, requestInfo):
        method = requestInfo.getMethod()
        path = url.getPath()
        
        # ==========================================
        # STEALTH: DEDUPLICATION ENGINE
        # ==========================================
        if CONFIG["stealth_mode"]["enable_deduplication"]:
            # Generalize the path to group IDs (e.g., /api/user/1055 -> /api/user/<id>)
            generalized_path = re.sub(r'/\d+', '/<id>', path)
            endpoint_sig = method + ":" + generalized_path
            
            with self.lock:
                if endpoint_sig in self.fuzzed_endpoints:
                    return # We already fuzzed this endpoint structure, stay quiet.
                self.fuzzed_endpoints.add(endpoint_sig)

        httpService = messageInfo.getHttpService()
        parameters = requestInfo.getParameters()
        headers = list(requestInfo.getHeaders())
        body = requestBytes[requestInfo.getBodyOffset():]
        
        # ==========================================
        # 1. STANDARD PARAMETER & COOKIE FUZZING
        # ==========================================
        for param in parameters:
            val = param.getValue()
            name = param.getName().lower()
            
            is_target = any(t in name for t in CONFIG["target_parameters"])
            
            if is_target or val.isdigit():
                try:
                    if val.isdigit():
                        orig_id = int(val)
                        fuzz_vals = [str(orig_id + 1)] if CONFIG["test_strategies"]["sequential"] else []
                        fuzz_vals.extend(CONFIG["test_strategies"]["edge_cases"])
                    else:
                        fuzz_vals = CONFIG["test_strategies"]["admin_ids"]

                    for fuzz_str in fuzz_vals:
                        new_param = self._helpers.buildParameter(param.getName(), fuzz_str, param.getType())
                        req_basic = self._helpers.updateParameter(requestBytes, new_param)
                        attack_name = "IDOR (Cookie)" if param.getType() == 2 else "IDOR (Parameter)"
                        self.send_and_diff(attack_name, param.getName(), val, fuzz_str, originalBodySize, httpService, req_basic)

                        if param.getType() in [0, 1]: 
                            req_hpp = self._helpers.addParameter(requestBytes, new_param)
                            self.send_and_diff("IDOR (HPP)", param.getName(), val, "Array", originalBodySize, httpService, req_hpp)

                except Exception:
                    pass

        # ==========================================
        # 2. DEEP JSON BODY FUZZING
        # ==========================================
        body_str = self._helpers.bytesToString(body)
        if body_str.strip().startswith("{") or body_str.strip().startswith("["):
            try:
                json_data = json.loads(body_str)
                modified_jsons = self.modify_json_ids(json_data)
                
                for mod_json, target_key, old_val, new_val in modified_jsons:
                    mod_body = self._helpers.stringToBytes(json.dumps(mod_json))
                    req_json = self._helpers.buildHttpMessage(headers, mod_body)
                    self.send_and_diff("IDOR (Deep JSON Parsing)", "JSON Key: " + target_key, str(old_val), str(new_val), originalBodySize, httpService, req_json)
            except Exception:
                pass 

        # ==========================================
        # 3. HEADER FUZZING (X-User-Id, etc.)
        # ==========================================
        for i, header in enumerate(headers):
            if ":" in header and i > 0: 
                h_name, h_val = header.split(":", 1)
                h_val = h_val.strip()
                
                if h_val.isdigit() and any(t in h_name.lower() for t in CONFIG["target_parameters"]):
                    fuzz_val = str(int(h_val) + 1)
                    new_headers = list(headers)
                    new_headers[i] = h_name + ": " + fuzz_val
                    req_header = self._helpers.buildHttpMessage(new_headers, body)
                    self.send_and_diff("IDOR (HTTP Header)", h_name, h_val, fuzz_val, originalBodySize, httpService, req_header)

        # ==========================================
        # 4. REST PATH & UUID FUZZING
        # ==========================================
        match_rest = re.search(r'/(\d+)/?$', path)
        if match_rest:
            orig_rest = match_rest.group(1)
            fuzz_rest = str(int(orig_rest) + 1)
            new_path = path.replace(orig_rest, fuzz_rest)
            req_rest = self.rebuild_request(headers, new_path, body)
            self.send_and_diff("IDOR (REST Path)", "Path", orig_rest, fuzz_rest, originalBodySize, httpService, req_rest)

        if CONFIG["test_strategies"]["uuid_downgrade"]:
            uuid_pattern = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', re.I)
            match_uuid = uuid_pattern.search(path)
            if match_uuid:
                orig_uuid = match_uuid.group(0)
                for num_val in ["1", "0"]:
                    path_uuid = path.replace(orig_uuid, num_val)
                    req_uuid = self.rebuild_request(headers, path_uuid, body)
                    self.send_and_diff("IDOR (UUID Downgrade)", "UUID Replace", orig_uuid, num_val, originalBodySize, httpService, req_uuid)

    # ==========================================
    # HELPER: RECURSIVE JSON PARSER
    # ==========================================
    def modify_json_ids(self, json_data):
        modifications = []
        def walk_and_modify(obj, path=""):
            if isinstance(obj, dict):
                for key, value in obj.items():
                    if any(t in key.lower() for t in CONFIG["target_parameters"]):
                        if isinstance(value, (int, float)) or (isinstance(value, str) and value.isdigit()):
                            orig_val = int(value)
                            new_val = orig_val + 1
                            mod_json = copy.deepcopy(json_data)
                            self.set_nested_value(mod_json, path + [key], new_val)
                            modifications.append((mod_json, key, orig_val, new_val))
                    walk_and_modify(value, path + [key])
            elif isinstance(obj, list):
                for i, item in enumerate(obj):
                    walk_and_modify(item, path + [i])
        walk_and_modify(json_data, [])
        return modifications

    def set_nested_value(self, d, keys, value):
        for key in keys[:-1]:
            d = d[key]
        d[keys[-1]] = value

    def rebuild_request(self, headers, new_path, body):
        new_headers = list(headers)
        parts = new_headers[0].split(" ")
        if len(parts) >= 2:
            new_headers[0] = parts[0] + " " + new_path + " " + parts[2]
        return self._helpers.buildHttpMessage(new_headers, body)

    # ==========================================
    # DIFFING & REPORTING ENGINE
    # ==========================================
    def send_and_diff(self, attack_type, target, orig_val, fuzz_val, orig_size, httpService, fuzzed_request):
        try:
            # STEALTH: Apply the requested throttle delay
            if CONFIG["stealth_mode"]["delay_seconds"] > 0:
                time.sleep(CONFIG["stealth_mode"]["delay_seconds"])

            httpRequestResponse = self._callbacks.makeHttpRequest(httpService, fuzzed_request)
            fuzzed_response = httpRequestResponse.getResponse()
            
            if not fuzzed_response: return
                
            responseInfo = self._helpers.analyzeResponse(fuzzed_response)
            statusCode = responseInfo.getStatusCode()
            fuzzSize = len(fuzzed_response) - responseInfo.getBodyOffset()
            
            if 200 <= statusCode < 300 and fuzzSize != orig_size:
                print("[ALERT] Found " + attack_type + " on: " + target)
                
                description = """
                The plugin detected a potential <b>%s</b>.<br><br>
                The server responded with a <b>%d OK</b> status code, and the response body size differed from the baseline request.
                <br><br>
                <b><u>Fuzzing Details:</u></b>
                <ul>
                    <li><b>Target:</b> %s</li>
                    <li><b>Original Value:</b> %s</li>
                    <li><b>Fuzzed Value:</b> %s</li>
                </ul>
                <b><u>Response Diff:</u></b>
                <ul>
                    <li><b>Original Size:</b> %d bytes</li>
                    <li><b>Fuzzed Size:</b> %d bytes</li>
                </ul>
                <br>
                <i>Review the attached Request/Response to manually verify if sensitive data was leaked.</i>
                """ % (attack_type, statusCode, target, orig_val, fuzz_val, orig_size, fuzzSize)
                
                issue = EnhancedScanIssue(
                    httpService,
                    self._helpers.analyzeRequest(fuzzed_request).getUrl(),
                    [httpRequestResponse], 
                    attack_type,            
                    description,            
                    "High",                 
                    "Tentative"                
                )
                self._callbacks.addScanIssue(issue)
        except Exception as e:
            pass

class EnhancedScanIssue(IScanIssue):
    def __init__(self, httpService, url, httpMessages, name, detail, severity, confidence):
        self._httpService = httpService
        self._url = url
        self._httpMessages = httpMessages
        self._name = name
        self._detail = detail
        self._severity = severity
        self._confidence = confidence

    def getUrl(self): return self._url
    def getIssueName(self): return self._name
    def getIssueType(self): return 0
    def getSeverity(self): return self._severity
    def getConfidence(self): return self._confidence
    def getIssueBackground(self): return "Insecure Direct Object Reference (IDOR) / BOLA occurs when an application provides direct access to objects based on user-supplied input."
    def getRemediationBackground(self): return "Implement robust Access Control Lists (ACLs) or Role-Based Access Control (RBAC)."
    def getIssueDetail(self): return self._detail
    def getRemediationDetail(self): return None
    def getHttpMessages(self): return self._httpMessages
    def getHttpService(self): return self._httpService
