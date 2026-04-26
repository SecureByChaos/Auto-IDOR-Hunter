# 🎯 Ultimate IDOR & BOLA Fuzzer (Burp Suite Extension)

An automated, passive Burp Suite extension written in Python that hunts for Insecure Direct Object Reference (IDOR) and Broken Object Level Authorization (BOLA) vulnerabilities. 

Unlike active scanners that blindly bombard targets with Intruder payloads, this tool acts as a silent assistant. It listens to your normal proxy traffic, identifies object references across URLs, Headers, Cookies, and deep JSON bodies, and stealthily mutates them in the background. Findings are pushed directly into Burp Suite's native Dashboard with rich HTML reports.

## ✨ Key Features
* **The Config Matrix:** Easily toggle testing strategies (like UUID downgrades or edge cases) and define custom target parameter names right at the top of the script.
* **Deep JSON Parsing:** Recursively walks through complex, nested JSON objects (like GraphQL variables) to find and fuzz embedded IDs.
* **Header & Cookie Fuzzing:** Automatically hunts for custom developer headers (e.g., `X-User-Id`) and session cookies to test for structural IDORs.

## ⚔️ The 12 Attack Techniques
When the fuzzer intercepts a successful `200 OK` response, it applies the following bypass techniques in hidden background threads:

1. **Basic Parameter Tampering:** Increment/Decrement numeric IDs (`?id=1055` -> `?id=1056`).
2. **HTTP Parameter Pollution (HPP):** Duplicates ID parameters to confuse routing.
3. **Array Wrapping:** Converts integers to arrays (`?id[]=1056`).
4. **Edge-Case Injection:** Tests boundary and administrative IDs (`0`, `-1`, `1`).
5. **API Version Downgrading (BOLA):** Hunts for `/v2/` or `/v3/` in the URL and downgrades to `/v1/` to test legacy endpoints.
6. **HTTP Method Substitution:** Clones `GET` requests and fires them as `PUT` to check for unprotected state-changing endpoints.
7. **RESTful Path Fuzzing:** Modifies IDs directly in the URL structure (`/api/users/1056`).
8. **File Extension Bypasses:** Appends extensions to bypass routing middleware (`/api/users/1056.json`).
9. **Path Traversal Wrapping:** Uses traversal sequences to bypass WAFs (`/api/users/1055/../1056`).
10. **X-Original-URL Bypass:** Injects routing headers to trick backend load balancers.
11. **X-Rewrite-URL Bypass:** Injects rewrite headers with fuzzed paths.
12. **UUID Downgrading:** Hunts for UUIDs (`550e8400...`) and attempts to downgrade them to integers (`1` or `0`) to exploit weak database type-juggling.

## 🛠️ Prerequisites
* Burp Suite Professional (Required for the native Dashboard/Issue Tracker integration).
* [Jython Standalone JAR](https://www.jython.org/download) configured in Burp Suite (`Extender` -> `Options` -> `Python Environment`).

## 🚀 Installation
1. Clone this repository or download the `auto_idor_hunter.py` file.
2. Open Burp Suite.
3. Navigate to **Extensions** -> **Installed**.
4. Click **Add**.
5. Set the **Extension Type** to `Python`.
6. Click **Select File...** and choose the `auto_idor_hunter.py` script.
7. Click **Next**. Ensure there are no errors in the `Errors` tab and look for the successful load message in the `Output` tab.

## 💻 Usage
1. **Configure (Optional):** Open the `.py` file in a text editor and modify the `CONFIG` block at the top to add custom parameter names specific to your target (e.g., `invoice_number`).
2. **Define Your Scope (CRITICAL):** This extension strictly respects Burp Suite's scope. Go to `Target` -> `Site map` and add your target to the scope. The plugin will completely ignore all out-of-scope traffic.
3. **Browse Normally:** Turn off Burp Intercept and use the target web application as a normal user.
4. **Check the Dashboard:** The plugin silently fuzzes IDs based on the traffic you generate. If it detects a successful status code with a modified body length, it generates a **High Severity** issue in your Burp Suite Dashboard.
5. **Manual Verification:** Right-click the request attached to the generated issue, send it to Repeater, and manually verify if sensitive data was leaked.

## ⚠️ Disclaimer
**For Educational and Authorized Testing Purposes Only.**
Because this tool cross-multiplies payloads (testing multiple variations per intercepted request), it generates significant background traffic. Only use this extension on applications where you have explicit, written permission to perform aggressive penetration testing. The authors are not responsible for any misuse, damage, or WAF triggers caused by this tool.