\# 🎯 Ultimate IDOR \& BOLA Fuzzer (Burp Suite Extension)



An automated, passive Burp Suite extension written in Python that hunts for Insecure Direct Object Reference (IDOR) and Broken Object Level Authorization (BOLA) vulnerabilities in the background while you test.



Unlike active scanners that blindly bombard targets, this tool listens to your normal browsing traffic, identifies object references, and stealthily mutates them using 8 distinct bypass techniques. Findings are pushed directly into Burp Suite's native Dashboard with rich HTML reports.



\## ✨ Features

This extension automatically intercepts successful `200 OK` responses and applies the following 8 fuzzing techniques in background threads:

1\. \*\*Basic Parameter Tampering:\*\* Increment/Decrement numeric IDs (`?id=1055` -> `?id=1056`).

2\. \*\*HTTP Parameter Pollution (HPP):\*\* Duplicates ID parameters to confuse routing.

3\. \*\*Array Wrapping:\*\* Converts integers to arrays (`?id\[]=1056`).

4\. \*\*API Version Downgrading (BOLA):\*\* Automatically hunts for `/v1/`, `/v2/`, etc., and tests legacy endpoints.

5\. \*\*RESTful Path Fuzzing:\*\* Identifies IDs in the URL path (`/api/users/1055`) and mutates them.

6\. \*\*File Extension Bypasses:\*\* Appends extensions to bypass routing logic (`/api/users/1056.json`).

7\. \*\*Path Traversal Wrapping:\*\* Uses traversal sequences to bypass WAFs (`/api/users/1055/../1056`).

8\. \*\*HTTP Method Substitution:\*\* Clones `GET` requests and fires them as `PUT` requests to check for unprotected state-changing endpoints.



\## 🛠️ Prerequisites

\* Burp Suite Professional (Required for the native Dashboard/Issue Tracker integration).

\* \[Jython Standalone JAR](https://www.jython.org/download) configured in Burp Suite (`Extender` -> `Options` -> `Python Environment`).



\## 🚀 Installation

1\. Clone this repository or download the `auto\_idor\_hunter.py` file.

2\. Open Burp Suite.

3\. Navigate to \*\*Extensions\*\* -> \*\*Installed\*\*.

4\. Click \*\*Add\*\*.

5\. Set the \*\*Extension Type\*\* to `Python`.

6\. Click \*\*Select File...\*\* and choose the `auto\_idor\_hunter.py` script.

7\. Click \*\*Next\*\*. Ensure there are no errors in the `Errors` tab and look for the successful load message in the `Output` tab.



\## 💻 Usage

1\. \*\*Define Your Scope (CRITICAL):\*\* This extension strictly respects Burp Suite's scope. Go to `Target` -> `Site map` and add your target to the scope. The plugin will ignore all out-of-scope traffic.

2\. \*\*Browse Normally:\*\* Turn off Burp Intercept and use the target web application as a normal user. Click on profiles, invoices, settings, etc.

3\. \*\*Check the Dashboard:\*\* The plugin will silently fuzz IDs in the background based on the traffic you generate. If it detects a successful status code with a modified body length, it will generate a \*\*High Severity\*\* issue in your Burp Suite Dashboard.

4\. \*\*Manual Verification:\*\* Right-click the request attached to the generated issue, send it to Repeater, and manually verify if sensitive data was actually leaked.



\## ⚠️ Disclaimer

\*\*For Educational and Authorized Testing Purposes Only.\*\*

Because this tool cross-multiplies payloads (testing up to 8 variations per intercepted request), it generates significant background traffic. Only use this extension on applications where you have explicit, written permission to perform aggressive penetration testing. The authors are not responsible for any misuse, damage, or WAF triggers caused by this tool.

