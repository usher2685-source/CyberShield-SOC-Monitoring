import base64
import requests
from flask import send_file
from io import BytesIO

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)
from reportlab.lib.styles import getSampleStyleSheet

VT_API_KEY = "PASTE_YOUR_API_KEY_HERE"
from flask import Flask, request
from urllib.parse import urlparse
import ipaddress
import sqlite3
from datetime import datetime
from html import escape

app = Flask(__name__)

DB = "cybershield.db"

def init_db():
    conn = sqlite3.connect(DB)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT,
            score INTEGER,
            status TEXT,
            scanned_at TEXT
        )
    """)
    conn.commit()
    conn.close()


def scan_url(url):
    score = 0
    reasons = []

    parsed = urlparse(url)

    if len(url) > 2048:
        return 100, "HIGH RISK", ["URL too long"]

    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return 0, "INVALID", ["Invalid URL"]

    host = parsed.hostname.lower()

    if parsed.scheme != "https":
        score += 15
        reasons.append("HTTPS missing")

    if "@" in url:
        score += 25
        reasons.append("Contains @ symbol")

    try:
        ipaddress.ip_address(host)
        score += 30
        reasons.append("IP address hostname")
    except ValueError:
        pass

    if host.startswith("xn--") or ".xn--" in host:
        score += 20
        reasons.append("Internationalized domain label")

    if len(host.split(".")) > 4:
        score += 15
        reasons.append("Many subdomains")

    keywords = [
        "login", "verify", "account",
        "password", "secure", "update"
    ]

    if any(word in host for word in keywords):
        score += 15
        reasons.append("Suspicious keyword")

    score = min(score, 100)

    if score >= 50:
        status = "HIGH RISK"
    elif score >= 25:
        status = "SUSPICIOUS"
    else:
        status = "LOW RISK"

    if not reasons:
        reasons.append("No basic warning patterns")

    return score, status, reasons


def save_scan(url, score, status):
    conn = sqlite3.connect(DB)
    conn.execute(
        "INSERT INTO scans (url, score, status, scanned_at) VALUES (?, ?, ?, ?)",
        (url, score, status, datetime.now().isoformat())
    )
    conn.commit()
    conn.close()


def virustotal_lookup(url):
    if VT_API_KEY == "PASTE_YOUR_API_KEY_HERE":
        return {"error": "API key not configured"}

    url_id = base64.urlsafe_b64encode(
        url.encode()
    ).decode().rstrip("=")

    endpoint = (
        "https://www.virustotal.com/api/v3/urls/"
        + url_id
    )

    headers = {"x-apikey": VT_API_KEY}

    try:
        response = requests.get(
            endpoint,
            headers=headers,
            timeout=15
        )

        if response.status_code == 404:
            return {"error": "No existing report found"}

        response.raise_for_status()

        data = response.json()["data"]["attributes"]
        stats = data.get("last_analysis_stats", {})

        return {
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0)
        }

    except requests.exceptions.RequestException:
        return {"error": "API connection failed"}

    except (ValueError, KeyError, TypeError):
        return {"error": "Invalid API response"}


@app.route("/", methods=["GET", "POST"])
def home():
    result = ""

    if request.method == "POST":
        url = request.form.get("url", "").strip()

        if len(url) <= 2048:
            score, status, reasons = scan_url(url)
            save_scan(url, score, status)

            if status != "INVALID":
                vt = virustotal_lookup(url)
            else:
                vt = {"error": "Invalid URL"}

            if "error" in vt:
                vt_html = (
                    "<p>VirusTotal: "
                    + escape(vt["error"]) + "</p>"
                )
            else:
                vt_html = f"""
                <h3>VirusTotal Intelligence</h3>
                <p>Malicious: {vt['malicious']}</p>
                <p>Suspicious: {vt['suspicious']}</p>
                <p>Harmless: {vt['harmless']}</p>
                <p>Undetected: {vt['undetected']}</p>
                """

            result = f"""
            <div class="alert">
                <h2>{escape(status)}</h2>
                <h3>Risk Score: {score}/100</h3>
                <p>{escape(', '.join(reasons))}</p>
                {vt_html}
            </div>
            """

    conn = sqlite3.connect(DB)

    total = conn.execute(
        "SELECT COUNT(*) FROM scans"
    ).fetchone()[0] or 0

    high = conn.execute(
        "SELECT COUNT(*) FROM scans WHERE status='HIGH RISK'"
    ).fetchone()[0] or 0

    suspicious = conn.execute(
        "SELECT COUNT(*) FROM scans WHERE status='SUSPICIOUS'"
    ).fetchone()[0] or 0

    low = conn.execute(
        "SELECT COUNT(*) FROM scans WHERE status='LOW RISK'"
    ).fetchone()[0] or 0

    rows = conn.execute(
        """SELECT url, score, status, scanned_at
        FROM scans ORDER BY id DESC LIMIT 10"""
    ).fetchall()

    conn.close()

    history = ""

    for url, score, status, date in rows:
        history += f"""
        <tr>
            <td>{escape(url)}</td>
            <td>{score}</td>
            <td>{escape(status)}</td>
            <td>{escape(date)}</td>
        </tr>
        """

    return f"""
    <!DOCTYPE html>
    <html>
    <head>
    <title>CyberShield SOC</title>
    <meta name="viewport"
    content="width=device-width, initial-scale=1">

    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>

    <style>
    * {{
        box-sizing: border-box;
    }}

    body {{
        margin: 0;
        padding: 15px;
        background: #0b1120;
        color: #e2e8f0;
        font-family: Arial, sans-serif;
    }}

    header {{
        background: #111c30;
        padding: 20px;
        border-radius: 12px;
        border-left: 5px solid #06b6d4;
        margin-bottom: 20px;
    }}

    header h1 {{
        color: #22d3ee;
        margin: 0;
    }}

    .subtitle {{
        color: #94a3b8;
    }}

    .grid {{
        display: grid;
        grid-template-columns:
        repeat(auto-fit, minmax(140px, 1fr));
        gap: 12px;
    }}

    .card {{
        background: #172337;
        padding: 18px;
        border-radius: 12px;
        border: 1px solid #263750;
    }}

    .card h2 {{
        font-size: 27px;
        margin: 10px 0;
    }}

    .cyan {{ color: #22d3ee; }}
    .red {{ color: #f87171; }}
    .yellow {{ color: #fbbf24; }}
    .green {{ color: #4ade80; }}

    .panel {{
        background: #172337;
        padding: 20px;
        margin-top: 18px;
        border-radius: 12px;
        border: 1px solid #263750;
    }}

    input {{
        width: 100%;
        padding: 14px;
        border-radius: 8px;
        border: 1px solid #475569;
        background: #0b1120;
        color: white;
    }}

    button {{
        background: #0891b2;
        color: white;
        border: none;
        padding: 13px 22px;
        border-radius: 8px;
        margin-top: 12px;
        font-weight: bold;
    }}

    .alert {{
        background: #263750;
        padding: 15px;
        margin-top: 15px;
        border-radius: 10px;
        overflow-wrap: anywhere;
    }}

    .table-wrap {{
        overflow-x: auto;
    }}

    table {{
        width: 100%;
        min-width: 550px;
        border-collapse: collapse;
        font-size: 12px;
    }}

    th, td {{
        padding: 12px;
        border-bottom: 1px solid #334155;
        text-align: left;
        overflow-wrap: anywhere;
    }}

    th {{
        color: #22d3ee;
    }}

    footer {{
        text-align: center;
        color: #64748b;
        margin-top: 30px;
    }}
    </style>
    </head>

    <body>

    <header>
        <h1>🛡️ CyberShield SOC</h1>
        <p class="subtitle">
        Security Operations Center |
        Threat Monitoring Dashboard
        </p>
        <span class="green">● LOCAL SERVER ACTIVE</span>
    </header>

    <div class="grid">

        <div class="card">
            <p>Total Scans</p>
            <h2 class="cyan">{total}</h2>
        </div>

        <div class="card">
            <p>High Risk</p>
            <h2 class="red">{high}</h2>
        </div>

        <div class="card">
            <p>Suspicious</p>
            <h2 class="yellow">{suspicious}</h2>
        </div>

        <div class="card">
            <p>Low Risk</p>
            <h2 class="green">{low}</h2>
        </div>

    </div>

    <div class="panel">
        <h3>🔍 Threat Intelligence Scanner</h3>

        <form method="POST">
            <input type="text" name="url"
            placeholder="Enter URL to analyse"
            required maxlength="2048">

            <button type="submit">SCAN URL</button>
        </form>

        {result}
    </div>

    <div class="panel">
        <h3>📊 Threat Distribution</h3>
        <div style="height:260px; position:relative;">
    <div style="height:260px; position:relative;">
    <canvas id="threatChart"></canvas>
</div>
</div.js
    </div>

    <div class="panel">
        <h3>🚨 Recent Security Events</h3>

        <input id="searchBox"
        placeholder="Search scan history...">

        <br><br>

        <div class="table-wrap">
        <table id="historyTable">
            <tr>
                <th>URL</th>
                <th>Score</th>
                <th>Status</th>
                <th>Date</th>
            </tr>
            {history}
        </table>
        </div>
    </div>

    <footer>
        CyberShield SOC | Educational Security Project
    </footer>

    <script>
    const ctx = document.getElementById('threatChart');

    new Chart(ctx, {{
        type: 'doughnut',
        data: {{
            labels: [
                'High Risk',
                'Suspicious',
                'Low Risk'
            ],
            datasets: [{{
                data: [{high}, {suspicious}, {low}],
                backgroundColor: [
                    '#ef4444',
                    '#f59e0b',
                    '#22c55e'
                ],
                borderWidth: 0
            }}]
        }},
        options: {{
            responsive: true,
            maintainAspectRatio: false,
            plugins: {{
                legend: {{
                    labels: {{ color: '#e2e8f0' }}
                }}
            }}
        }}
    }});

    document.getElementById('searchBox')
    .addEventListener('input', function() {{
        let filter = this.value.toLowerCase();

        document.querySelectorAll(
            '#historyTable tr:not(:first-child)'
        ).forEach(function(row) {{
            row.style.display =
                row.innerText.toLowerCase()
                .includes(filter) ? '' : 'none';
        }});
    }});
    </script>

    </body>
    </html>
    """

    save_scan(url, score, status)
    result = ""

    if request.method == "POST":
        url = request.form.get("url", "").strip()

        if len(url) <= 2048:
            score, status, reasons = scan_url(url)
            save_scan(url, score, status)
            
        vt = virustotal_lookup(url)

        if "error" in vt:
            vt_html = "<p>VirusTotal: " + escape(vt["error"]) + "</p>"
        else:
            vt_html = f"""
            <h3>VirusTotal Report</h3>
            <p>Malicious detections: {vt['malicious']}</p>
            <p>Suspicious detections: {vt['suspicious']}</p>
            <p>Harmless detections: {vt['harmless']}</p>
            <p>Undetected: {vt['undetected']}</p>
            """


            result = f"""
            {vt_html}
            <div class='result'>
            <h2>{escape(status)}</h2>
            <h3>Risk Score: {score}/100</h3>
            <p>{escape(', '.join(reasons))}</p>
            </div>
            """

    conn = sqlite3.connect(DB)
    total = conn.execute(
        "SELECT COUNT(*) FROM scans"
    ).fetchone()[0]

    rows = conn.execute(
        "SELECT url, score, status, scanned_at FROM scans ORDER BY id DESC LIMIT 10"
    ).fetchall()
    stats = conn.execute("""
SELECT
COUNT(*),
SUM(CASE WHEN status='HIGH RISK' THEN 1 ELSE 0 END),
SUM(CASE WHEN status='SUSPICIOUS' THEN 1 ELSE 0 END),
SUM(CASE WHEN status='LOW RISK' THEN 1 ELSE 0 END)
FROM scans
""").fetchone()
    conn.close()

    history = ""

    for url, score, status, date in rows:
        history += f"""
        <tr>
        <td>{escape(url)}</td>
        <td>{score}</td>
        <td>{escape(status)}</td>
        <td>{escape(date)}</td>
        </tr>
        """

    return f"""
    <html>
    <head>
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>CyberShield</title>
    <style>
    body {{
        background:#101827;
        color:white;
        font-family:Arial;
        padding:20px;
    }}
    .box {{
        background:#1e293b;
        padding:20px;
        border-radius:12px;
        margin-bottom:20px;
    }}
    input {{
        width:90%;
        padding:12px;
        border-radius:8px;
    }}
    button {{
        padding:12px 25px;
        background:#06b6d4;
        border:0;
        margin-top:12px;
        border-radius:8px;
    }}
    .result {{
        background:#334155;
        padding:15px;
        margin-top:15px;
    }}
    table {{
        width:100%;
        font-size:12px;
        text-align:left;
    }}
    td, th {{
        padding:8px;
        border-bottom:1px solid #475569;
        overflow-wrap:anywhere;
    }}
    </style>
    </head>
    <body>
    <h1>🛡️ CyberShield</h1>
    <div class="box">
    <h3>URL Scanner</h3>
    <form method="POST">
    <input name="url" placeholder="Enter URL" required maxlength="2048">
    <br>
    <button>SCAN URL</button>
    </form>
    {result}
    </div>

    <div class="box">
<h2>Security Analytics</h2>

<h3>Total Scans: {stats[0] or 0}</h3>
<h3 style="color:#ef4444">
High Risk: {stats[1] or 0}
</h3>

<h3 style="color:#f59e0b">
Suspicious: {stats[2] or 0}
</h3>

<h3 style="color:#22c55e">
Low Risk: {stats[3] or 0}
</h3>

</div>

    <div class="box">
    <h3>Recent Scan History</h3>
    <table>
    <tr>
    <th>URL</th><th>Score</th>
    <th>Status</th><th>Date</th>
    </tr>
    {history}
    </table>
    </div>
    </body>
    </html>
    """


init_db()


@app.route("/report")
def download_report():
    from io import BytesIO
    from flask import send_file
    from reportlab.lib.pagesizes import A4
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    from reportlab.lib import colors
    from reportlab.lib.styles import getSampleStyleSheet
    from datetime import datetime

    conn = sqlite3.connect(DB)

    total = conn.execute(
        "SELECT COUNT(*) FROM scans"
    ).fetchone()[0]

    high = conn.execute(
        "SELECT COUNT(*) FROM scans WHERE UPPER(status) LIKE '%HIGH%'"
    ).fetchone()[0]

    suspicious = conn.execute(
        "SELECT COUNT(*) FROM scans WHERE UPPER(status) LIKE '%SUSPICIOUS%'"
    ).fetchone()[0]

    low = conn.execute(
        "SELECT COUNT(*) FROM scans WHERE UPPER(status) LIKE '%LOW%'"
    ).fetchone()[0]

    rows = conn.execute("""
        SELECT url, score, scanned_at
        FROM scans
        ORDER BY id DESC
    """).fetchall()

    conn.close()

    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4)
    styles = getSampleStyleSheet()

    elements = [
        Paragraph("CyberShield SOC Security Report", styles["Title"]),
        Spacer(1, 10),
        Paragraph("Security Operations Center Report", styles["Heading2"]),
        Paragraph(
            "Generated: " + datetime.now().strftime("%d-%m-%Y %H:%M:%S"),
            styles["Normal"]
        ),
        Spacer(1, 20),
        Paragraph("SOC Dashboard Summary", styles["Heading2"])
    ]

    summary = [
        ["Total Scans", "High Risk", "Suspicious", "Low Risk"],
        [str(total), str(high), str(suspicious), str(low)]
    ]

    summary_table = Table(summary)
    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("PADDING", (0, 0), (-1, -1), 8)
    ]))

    elements.extend([summary_table, Spacer(1, 20)])
    elements.append(
        Paragraph("Scan History", styles["Heading2"])
    )

    data = [["URL", "Score", "Date & Time"]]

    for url, score, scanned_at in rows:
        data.append([
            Paragraph(str(url), styles["BodyText"]),
            str(score),
            Paragraph(str(scanned_at), styles["BodyText"])
        ])

    if not rows:
        data.append(["No scan records", "", ""])

    history_table = Table(
        data,
        colWidths=[240, 60, 180],
        repeatRows=1
    )

    history_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("PADDING", (0, 0), (-1, -1), 6)
    ]))

    elements.append(history_table)
    elements.append(Spacer(1, 20))
    elements.append(
        Paragraph(
            "Educational Security Monitoring Project",
            styles["Normal"]
        )
    )

    doc.build(elements)
    buffer.seek(0)

    return send_file(
        buffer,
        mimetype="application/pdf",
        as_attachment=True,
        download_name="CyberShield_SOC_Report.pdf"
    )

def download_report():
    from io import BytesIO
    from flask import send_file
    from reportlab.lib.pagesizes import A4
    from reportlab.platypus import (
        SimpleDocTemplate,
        Paragraph,
        Spacer
    )
    from reportlab.lib.styles import getSampleStyleSheet
    from datetime import datetime

    buffer = BytesIO()

    doc = SimpleDocTemplate(buffer, pagesize=A4)
    styles = getSampleStyleSheet()

    elements = []

    elements.append(
        Paragraph("CyberShield SOC Security Report", styles["Title"])
    )

    elements.append(Spacer(1, 20))

    elements.append(
        Paragraph("Security Operations Center Report", styles["Heading2"])
    )

    elements.append(Spacer(1, 15))

    elements.append(
        Paragraph(
            "Generated: " + datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            styles["Normal"]
        )
    )

    elements.append(Spacer(1, 20))

    elements.append(
        Paragraph(
            "This is an educational security monitoring project report.",
            styles["Normal"]
        )
    )

    doc.build(elements)

    buffer.seek(0)

    return send_file(
        buffer,
        mimetype="application/pdf",
        as_attachment=True,
        download_name="CyberShield_Report.pdf"
    )

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
