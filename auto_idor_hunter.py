# -*- coding: utf-8 -*-
from burp import IBurpExtender, IHttpListener, IScanIssue
import threading
import re

class BurpExtender(IBurpExtender, IHttpListener):
    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        
        # Initialize extension
        callbacks.setExtensionName("Ultimate IDOR & BOLA Fuzzer")
        callbacks.registerHttpListener(self)
        print("Ultimate IDOR & BOLA Fuzzer loaded! All techniques armed.")
        print("Monitoring in-scope traffic for vulnerabilities...")
        
    def processHttpMessage(self, toolFlag, messageIsRequest, messageInfo):
        # We only process responses so we have a baseline length to compare against
        if messageIsRequest:
            return
            
        requestInfo = self._helpers.analyzeRequest(messageInfo)
        url = requestInfo.getUrl()
        
        # STRICT SCOPE CHECK: Prevents accidental fuzzing of third-party domains
        if not self._callbacks.isInScope(url):
            return
            
        responseBytes = messageInfo.getResponse()
        if not responseBytes:
            return
            
        responseInfo = self._helpers.analyzeResponse(responseBytes)
        statusCode = responseInfo.getStatusCode()
        
        # Only evaluate requests that were originally successful
        if statusCode < 200 or statusCode >= 300:
            return
            
        originalBodySize = len(responseBytes) - responseInfo.getBodyOffset()
        requestBytes = messageInfo.getRequest()
        
        # Spin off a background thread so we don't slow down the proxy
        t = threading.Thread(target=self.fuzz_request, args=(messageInfo, url, requestBytes, originalBodySize, requestInfo))
        t.start()

    def fuzz_request(self, messageInfo, url, requestBytes, originalBodySize, requestInfo):
        httpService = messageInfo.getHttpService()
        parameters = requestInfo.getParameters()
        headers = list(requestInfo.getHeaders())
        body = requestBytes[requestInfo.getBodyOffset():]
        path = url.getPath()
        method = requestInfo.getMethod()
        
        # ==========================================
        # TECHNIQUES 1, 2, & 4: PARAMETER MUTATIONS
        # ==========================================
        for param in parameters:
            val = param.getValue()
            if val.isdigit():
                try:
                    orig_id = int(val)
                    fuzz_str = str(orig_id + 1)
                    
                    # Technique 1: Basic Parameter Tampering
                    new_param = self._helpers.buildParameter(param.getName(), fuzz_str, param.getType())
                    req_basic = self._helpers.updateParameter(requestBytes, new_param)
                    self.send_and_diff("IDOR (Basic Tampering)", param.getName(), str(orig_id), fuzz_str, originalBodySize, httpService, req_basic)

                    # Technique 2: HTTP Parameter Pollution (HPP) 
                    req_hpp = self._helpers.addParameter(requestBytes, new_param)
                    self.send_and_diff("IDOR (HPP)", param.getName(), str(orig_id), "Array["+str(orig_id)+","+fuzz_str+"]", originalBodySize, httpService, req_hpp)

                    # Technique 4: Array Wrapping (e.g., id[]=1056)
                    array_param = self._helpers.buildParameter(param.getName() + "[]", fuzz_str, param.getType())
                    req_array = self._helpers.updateParameter(requestBytes, array_param)
                    self.send_and_diff("IDOR (Array Wrapping)", param.getName()+"[]", str(orig_id), fuzz_str, originalBodySize, httpService, req_array)
                    
                except ValueError:
                    pass

        # ==========================================
        # TECHNIQUE 5: API VERSION DOWNGRADING (BOLA)
        # ==========================================
        match_version = re.search(r'(?i)(/v)(\d+)(/|$)', path)
        if match_version:
            try:
                current_ver = int(match_version.group(2))
                test_ver = 1 # Always test v1 legacy fallback
                if test_ver != current_ver:
                    new_path = path[:match_version.start(2)] + str(test_ver) + path[match_version.end(2):]
                    req_bola = self.rebuild_request(headers, new_path, body)
                    self.send_and_diff("BOLA (API Downgrade)", "Path Version", str(current_ver), str(test_ver), originalBodySize, httpService, req_bola)
            except ValueError:
                pass

        # ==========================================
        # TECHNIQUE 6: HTTP METHOD SUBSTITUTION
        # ==========================================
        if method == "GET":
            # Swap GET to PUT
            new_headers = list(headers)
            new_headers[0] = new_headers[0].replace("GET", "PUT", 1)
            req_method = self._helpers.buildHttpMessage(new_headers, body)
            self.send_and_diff("IDOR (Method Substitution)", "HTTP Method", "GET", "PUT", originalBodySize, httpService, req_method)

        # ==========================================
        # TECHNIQUE 7 & 8: PATH TRAVERSAL & EXTENSIONS
        # ==========================================
        # Matches RESTful paths like /api/users/1055
        match_rest_id = re.search(r'/(\d+)/?$', path)
        if match_rest_id:
            try:
                orig_rest_id = match_rest_id.group(1)
                fuzz_rest_id = str(int(orig_rest_id) + 1)
                
                # Technique 7: File Extension Bypass (.json)
                path_ext = path.replace(orig_rest_id, fuzz_rest_id + ".json")
                req_ext = self.rebuild_request(headers, path_ext, body)
                self.send_and_diff("IDOR (File Extension)", "REST Path", orig_rest_id, fuzz_rest_id+".json", originalBodySize, httpService, req_ext)

                # Technique 8: Path Traversal & Wrapping
                path_trav = path.replace(orig_rest_id, orig_rest_id + "/../" + fuzz_rest_id)
                req_trav = self.rebuild_request(headers, path_trav, body)
                self.send_and_diff("IDOR (Path Traversal)", "REST Path", orig_rest_id, orig_rest_id+"/../"+fuzz_rest_id, originalBodySize, httpService, req_trav)
            except ValueError:
                pass

    # Helper function to easily swap out the URL path in raw headers
    def rebuild_request(self, headers, new_path, body):
        new_headers = list(headers)
        parts = new_headers[0].split(" ")
        if len(parts) >= 2:
            new_headers[0] = parts[0] + " " + new_path + " " + parts[2]
        return self._helpers.buildHttpMessage(new_headers, body)

    # ==========================================
    # EVALUATION & REPORTING ENGINE
    # ==========================================
    def send_and_diff(self, attack_type, target, orig_val, fuzz_val, orig_size, httpService, fuzzed_request):
        try:
            httpRequestResponse = self._callbacks.makeHttpRequest(httpService, fuzzed_request)
            fuzzed_response = httpRequestResponse.getResponse()
            
            if not fuzzed_response:
                return
                
            responseInfo = self._helpers.analyzeResponse(fuzzed_response)
            statusCode = responseInfo.getStatusCode()
            fuzzSize = len(fuzzed_response) - responseInfo.getBodyOffset()
            
            # Diff Check: Successful status and different body size
            if 200 <= statusCode < 300 and fuzzSize != orig_size:
                print("[ALERT] Found " + attack_type + " on: " + target)
                
                description = """
                The plugin detected a potential <b>%s</b>.<br><br>
                The server responded with a <b>%d OK</b> status code, and the response body size differed from the baseline request, indicating that another user's data may have been successfully loaded.
                <br><br>
                <b><u>Fuzzing Details:</u></b>
                <ul>
                    <li><b>Target Parameter / Path:</b> %s</li>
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
                
                if "BOLA" in attack_type:
                    background = "Broken Object Level Authorization (BOLA) occurs when an application relies on client-provided IDs (like an API version downgrade) to determine which object to access, without properly verifying the user's authorization for that specific state or version."
                else:
                    background = "Insecure Direct Object Reference (IDOR) occurs when an application provides direct access to objects based on user-supplied input. If authorization is not enforced, attackers can bypass access controls by modifying these references."

                remedy = "Verify the controller handling <b>%s</b> properly validates the session user against the requested object ID." % target

                # Push the issue directly to the Burp Dashboard
                issue = EnhancedScanIssue(
                    httpService,
                    self._helpers.analyzeRequest(fuzzed_request).getUrl(),
                    [httpRequestResponse], 
                    attack_type,            
                    description,            
                    "High",                 
                    "Tentative",            
                    background,             
                    remedy                  
                )
                self._callbacks.addScanIssue(issue)
        except Exception as e:
            pass

# ==========================================
# CUSTOM SCAN ISSUE CLASS FOR BURP DASHBOARD
# ==========================================
class EnhancedScanIssue(IScanIssue):
    def __init__(self, httpService, url, httpMessages, name, detail, severity, confidence, issueBackground, remediationDetail):
        self._httpService = httpService
        self._url = url
        self._httpMessages = httpMessages
        self._name = name
        self._detail = detail
        self._severity = severity
        self._confidence = confidence
        self._issueBackground = issueBackground
        self._remediationDetail = remediationDetail

    def getUrl(self): return self._url
    def getIssueName(self): return self._name
    def getIssueType(self): return 0
    def getSeverity(self): return self._severity
    def getConfidence(self): return self._confidence
    def getIssueBackground(self): return self._issueBackground
    def getRemediationBackground(self): return "Implement robust Access Control Lists (ACLs) or Role-Based Access Control (RBAC). Ensure that every time an object is requested via an ID, the backend verifies that the currently authenticated session token has the explicit right to access that specific object ID."
    def getIssueDetail(self): return self._detail
    def getRemediationDetail(self): return self._remediationDetail
    def getHttpMessages(self): return self._httpMessages
    def getHttpService(self): return self._httpService