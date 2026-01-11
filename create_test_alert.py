<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Cloud Threat Detection</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
    <style>
        body {
            min-height: 100vh;
            background: radial-gradient(circle at top left, #1e293b, #020617);
            color: #e5e7eb;
            font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 1.5rem;
        }
        .card-glass {
            background: rgba(15, 23, 42, 0.9);
            border-radius: 1.5rem;
            border: 1px solid rgba(148, 163, 184, 0.3);
            box-shadow: 0 20px 40px rgba(15, 23, 42, 0.8);
        }
        .accent-pill {
            display: inline-flex;
            align-items: center;
            gap: 0.4rem;
            padding: 0.25rem 0.75rem;
            border-radius: 999px;
            background: rgba(56, 189, 248, 0.1);
            color: #7dd3fc;
            font-size: 0.8rem;
            letter-spacing: 0.08em;
            text-transform: uppercase;
        }
        .accent-dot {
            width: 8px;
            height: 8px;
            border-radius: 999px;
            background: #22c55e;
            box-shadow: 0 0 10px rgba(34, 197, 94, 0.7);
        }
        .btn-primary-modern {
            border-radius: 999px;
            padding: 0.75rem 1.8rem;
            font-weight: 600;
            border: none;
            background: linear-gradient(135deg, #38bdf8, #6366f1);
            box-shadow: 0 12px 25px rgba(37, 99, 235, 0.5);
        }
        .btn-primary-modern:hover {
            transform: translateY(-1px);
            box-shadow: 0 18px 35px rgba(37, 99, 235, 0.7);
        }
        .subtext {
            color: #9ca3af;
        }
        .chip {
            border-radius: 999px;
            padding: 0.35rem 0.85rem;
            font-size: 0.8rem;
            background: rgba(148, 163, 184, 0.12);
            color: #e5e7eb;
        }
    </style>
</head>
<body>
<div class="container">
    <div class="row justify-content-center">
        <div class="col-lg-7">
            <div class="card card-glass p-4 p-md-5">
                <div class="d-flex justify-content-between align-items-center mb-3">
                    <div class="accent-pill">
                        <span class="accent-dot"></span>
                        <span>Live AWS Monitoring</span>
                    </div>
                    <span class="text-muted small">Cloud Threat Detection v1.0</span>
                </div>

                <h1 class="display-5 fw-semibold mb-3">
                    Cloud Threat Detection <span class="text-info">Dashboard</span>
                </h1>
                <p class="subtext mb-4">
                    Visualize suspicious activities from AWS CloudTrail logs in one clean, minimal
                    dashboard. Each alert is generated from your own rule-based threat engine.
                </p>

                <div class="mb-4 d-flex flex-wrap gap-2">
                    <span class="chip">⚡ Rule-based detection</span>
                    <span class="chip">☁️ CloudTrail + S3</span>
                    <span class="chip">🌀 Python + Flask</span>
                </div>

                <div class="d-flex flex-wrap align-items-center gap-3">
                    <a href="/alerts" class="btn btn-primary-modern">
                        View Detected Alerts
                    </a>
                    <span class="subtext">
                        Run <code>analyze_logs.py</code>, then refresh alerts to see threats appear in real-time.
                    </span>
                </div>
            </div>
        </div>
    </div>
</div>
<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js"></script>
</body>
</html>
