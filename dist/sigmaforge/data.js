/* Generated from sigmaforge/rules and fixtures. Run npm script or node scripts/build-sigmaforge.mjs. */
window.SIGMAFORGE_DATA = {
  "rules": [
    {
      "slug": "encoded-powershell",
      "technique": "T1059.001",
      "tactic": "Execution",
      "triage": "Correlate initiating user, parent process, decoded command in a safe analysis environment, signer and downstream behavior.",
      "keywords": [
        "encoded",
        "powershell",
        "clickfix"
      ],
      "intel": "A synthetic threat report describes user-initiated PowerShell execution with an encoded command. Detect the process and switch; inspect ancestry and downstream actions.",
      "cases": [
        {
          "label": "Synthetic matching event",
          "expected": true,
          "event": {
            "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "CommandLine": "powershell.exe -EncodedCommand LAB_SAMPLE"
          }
        },
        {
          "label": "Synthetic non-matching event",
          "expected": false,
          "event": {
            "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "CommandLine": "powershell.exe -NoProfile Get-Date"
          }
        },
        {
          "label": "Missing core telemetry",
          "expected": false,
          "event": {
            "Host": "lab-01"
          }
        }
      ],
      "rule": {
        "title": "Encoded PowerShell execution",
        "id": "b3ffb534-2223-5e87-9609-6adec9696552",
        "status": "experimental",
        "description": "Detects PowerShell with an encoded-command switch; encoding is not inherently malicious.",
        "author": "Hareesh Haridas — SigmaForge portfolio",
        "logsource": {
          "product": "windows",
          "category": "process_creation"
        },
        "detection": {
          "selection": {
            "Image|endswith": [
              "\\powershell.exe",
              "\\pwsh.exe"
            ],
            "CommandLine|contains": [
              " -EncodedCommand ",
              " -enc "
            ]
          },
          "condition": "selection"
        },
        "falsepositives": [
          "Administrative automation and management scripts"
        ],
        "level": "medium",
        "tags": [
          "attack.execution",
          "attack.t1059.001"
        ]
      }
    },
    {
      "slug": "event-log-clear",
      "technique": "T1070.001",
      "tactic": "Defense Evasion",
      "triage": "Review the actor, log source, preceding process activity, approved change and other affected endpoints.",
      "keywords": [
        "event log",
        "log cleared",
        "1102"
      ],
      "intel": "Detects Security Event ID 1102 indicating the audit log was cleared.",
      "cases": [
        {
          "label": "Synthetic matching event",
          "expected": true,
          "event": {
            "EventID": 1102,
            "SubjectUserName": "lab-admin"
          }
        },
        {
          "label": "Synthetic non-matching event",
          "expected": false,
          "event": {
            "EventID": 4624,
            "SubjectUserName": "lab-user"
          }
        },
        {
          "label": "Missing core telemetry",
          "expected": false,
          "event": {
            "Host": "lab-01"
          }
        }
      ],
      "rule": {
        "title": "Windows Security log cleared",
        "id": "0e09ed1b-dcbf-554a-ad00-8337001720ad",
        "status": "experimental",
        "description": "Detects Security Event ID 1102 indicating the audit log was cleared.",
        "author": "Hareesh Haridas — SigmaForge portfolio",
        "logsource": {
          "product": "windows",
          "service": "security"
        },
        "detection": {
          "selection": {
            "EventID": 1102
          },
          "condition": "selection"
        },
        "falsepositives": [
          "Approved forensic or maintenance operations"
        ],
        "level": "high",
        "tags": [
          "attack.defense_evasion",
          "attack.t1070.001"
        ]
      }
    },
    {
      "slug": "remote-tunnel",
      "technique": "T1572",
      "tactic": "Command & Control",
      "triage": "Verify process ownership, approved tunnel configuration, network sessions and whether the process is still active.",
      "keywords": [
        "cloudflared",
        "tunnel",
        "remote access"
      ],
      "intel": "Detects cloudflared tunnel execution; review approved integrations before escalation.",
      "cases": [
        {
          "label": "Synthetic matching event",
          "expected": true,
          "event": {
            "Image": "C:\\Tools\\cloudflared.exe",
            "CommandLine": "cloudflared.exe tunnel --name lab-demo"
          }
        },
        {
          "label": "Synthetic non-matching event",
          "expected": false,
          "event": {
            "Image": "C:\\Tools\\cloudflared.exe",
            "CommandLine": "cloudflared.exe version"
          }
        },
        {
          "label": "Missing core telemetry",
          "expected": false,
          "event": {
            "Host": "lab-01"
          }
        }
      ],
      "rule": {
        "title": "Cloudflared tunnel process",
        "id": "ea32af4f-5d03-5445-973d-ad98da2eb1df",
        "status": "experimental",
        "description": "Detects cloudflared tunnel execution; review approved integrations before escalation.",
        "author": "Hareesh Haridas — SigmaForge portfolio",
        "logsource": {
          "product": "windows",
          "category": "process_creation"
        },
        "detection": {
          "selection": {
            "Image|endswith": "\\cloudflared.exe",
            "CommandLine|contains": "tunnel"
          },
          "condition": "selection"
        },
        "falsepositives": [
          "Approved application connectors or development tunnels"
        ],
        "level": "medium",
        "tags": [
          "attack.command_and_control",
          "attack.t1572"
        ]
      }
    },
    {
      "slug": "office-child-shell",
      "technique": "T1059",
      "tactic": "Execution",
      "triage": "Correlate document origin, child command, user, and subsequent network or file activity.",
      "keywords": [
        "office",
        "word",
        "excel",
        "shell"
      ],
      "intel": "Detects a Microsoft Office application directly launching a command shell.",
      "cases": [
        {
          "label": "Synthetic matching event",
          "expected": true,
          "event": {
            "ParentImage": "C:\\Office\\WINWORD.EXE",
            "Image": "C:\\Windows\\System32\\cmd.exe",
            "CommandLine": "cmd.exe /c echo lab"
          }
        },
        {
          "label": "Synthetic non-matching event",
          "expected": false,
          "event": {
            "ParentImage": "C:\\Office\\WINWORD.EXE",
            "Image": "C:\\Windows\\explorer.exe"
          }
        },
        {
          "label": "Missing core telemetry",
          "expected": false,
          "event": {
            "Host": "lab-01"
          }
        }
      ],
      "rule": {
        "title": "Office spawning command shell",
        "id": "d34dc715-8846-5152-9c30-66dce5caca08",
        "status": "experimental",
        "description": "Detects a Microsoft Office application directly launching a command shell.",
        "author": "Hareesh Haridas — SigmaForge portfolio",
        "logsource": {
          "product": "windows",
          "category": "process_creation"
        },
        "detection": {
          "selection": {
            "ParentImage|endswith": [
              "\\winword.exe",
              "\\excel.exe",
              "\\powerpnt.exe"
            ],
            "Image|endswith": [
              "\\cmd.exe",
              "\\powershell.exe",
              "\\pwsh.exe"
            ]
          },
          "condition": "selection"
        },
        "falsepositives": [
          "Document automation, approved Office add-ins"
        ],
        "level": "high",
        "tags": [
          "attack.execution",
          "attack.t1059"
        ]
      }
    },
    {
      "slug": "ai-agent-child-shell",
      "technique": "T1059",
      "tactic": "Execution",
      "triage": "Baseline by user and repository, prioritize unusual commands and access to sensitive resources; avoid broad exclusions.",
      "keywords": [
        "ai agent",
        "claude",
        "codex",
        "cursor",
        "windsurf"
      ],
      "intel": "A hunt seed for AI agent-to-shell relationships, not a maliciousness verdict.",
      "cases": [
        {
          "label": "Synthetic matching event",
          "expected": true,
          "event": {
            "ParentImage": "C:\\Tools\\claude.exe",
            "Image": "C:\\Windows\\System32\\cmd.exe",
            "CommandLine": "cmd.exe /c echo lab"
          }
        },
        {
          "label": "Synthetic non-matching event",
          "expected": false,
          "event": {
            "ParentImage": "C:\\Tools\\claude.exe",
            "Image": "C:\\Windows\\notepad.exe"
          }
        },
        {
          "label": "Missing core telemetry",
          "expected": false,
          "event": {
            "Host": "lab-01"
          }
        }
      ],
      "rule": {
        "title": "AI coding agent spawning a shell",
        "id": "82a7212e-069b-5a9e-a80d-816ef89c6e99",
        "status": "experimental",
        "description": "A hunt seed for AI agent-to-shell relationships, not a maliciousness verdict.",
        "author": "Hareesh Haridas — SigmaForge portfolio",
        "logsource": {
          "product": "windows",
          "category": "process_creation"
        },
        "detection": {
          "selection": {
            "ParentImage|endswith": [
              "\\claude.exe",
              "\\cursor.exe",
              "\\codex.exe",
              "\\windsurf.exe"
            ],
            "Image|endswith": [
              "\\cmd.exe",
              "\\powershell.exe",
              "\\pwsh.exe"
            ]
          },
          "condition": "selection"
        },
        "falsepositives": [
          "Normal agent-assisted development and build activity"
        ],
        "level": "low",
        "tags": [
          "attack.execution",
          "attack.t1059"
        ]
      }
    },
    {
      "slug": "scheduled-task-create",
      "technique": "T1053.005",
      "tactic": "Persistence",
      "triage": "Review task definition, principal, action path, execution history and change authorization.",
      "keywords": [
        "scheduled task",
        "schtasks",
        "persistence"
      ],
      "intel": "Detects task registration through schtasks.exe.",
      "cases": [
        {
          "label": "Synthetic matching event",
          "expected": true,
          "event": {
            "Image": "C:\\Windows\\System32\\schtasks.exe",
            "CommandLine": "schtasks.exe /create LAB_PLACEHOLDER"
          }
        },
        {
          "label": "Synthetic non-matching event",
          "expected": false,
          "event": {
            "Image": "C:\\Windows\\System32\\schtasks.exe",
            "CommandLine": "schtasks.exe /query"
          }
        },
        {
          "label": "Missing core telemetry",
          "expected": false,
          "event": {
            "Host": "lab-01"
          }
        }
      ],
      "rule": {
        "title": "Scheduled task creation utility",
        "id": "a0f55747-784d-51ca-86db-fe30b2e251e7",
        "status": "experimental",
        "description": "Detects task registration through schtasks.exe.",
        "author": "Hareesh Haridas — SigmaForge portfolio",
        "logsource": {
          "product": "windows",
          "category": "process_creation"
        },
        "detection": {
          "selection": {
            "Image|endswith": "\\schtasks.exe",
            "CommandLine|contains": " /create "
          },
          "condition": "selection"
        },
        "falsepositives": [
          "Software deployment and administrative scheduling"
        ],
        "level": "medium",
        "tags": [
          "attack.persistence",
          "attack.t1053.005"
        ]
      }
    },
    {
      "slug": "vss-tool",
      "technique": "T1490",
      "tactic": "Impact",
      "triage": "Review backup jobs, operator authorization, parent image and any concurrent ransomware indicators.",
      "keywords": [
        "shadow copy",
        "vssadmin",
        "backup"
      ],
      "intel": "Detects a deletion-related command string executed by vssadmin; validate context.",
      "cases": [
        {
          "label": "Synthetic matching event",
          "expected": true,
          "event": {
            "Image": "C:\\Windows\\System32\\vssadmin.exe",
            "CommandLine": "vssadmin.exe delete shadows LAB_PLACEHOLDER"
          }
        },
        {
          "label": "Synthetic non-matching event",
          "expected": false,
          "event": {
            "Image": "C:\\Windows\\System32\\vssadmin.exe",
            "CommandLine": "vssadmin.exe list shadows"
          }
        },
        {
          "label": "Missing core telemetry",
          "expected": false,
          "event": {
            "Host": "lab-01"
          }
        }
      ],
      "rule": {
        "title": "Shadow copy management deletion signal",
        "id": "065113fe-3964-5c00-bf5f-4a27428ce0d1",
        "status": "experimental",
        "description": "Detects a deletion-related command string executed by vssadmin; validate context.",
        "author": "Hareesh Haridas — SigmaForge portfolio",
        "logsource": {
          "product": "windows",
          "category": "process_creation"
        },
        "detection": {
          "selection": {
            "Image|endswith": "\\vssadmin.exe",
            "CommandLine|contains": "delete shadows"
          },
          "condition": "selection"
        },
        "falsepositives": [
          "Approved backup maintenance"
        ],
        "level": "high",
        "tags": [
          "attack.impact",
          "attack.t1490"
        ]
      }
    },
    {
      "slug": "certutil-decode",
      "technique": "T1140",
      "tactic": "Defense Evasion",
      "triage": "Validate input/output file provenance, signer, parent process and subsequent execution.",
      "keywords": [
        "certutil",
        "decode",
        "base64"
      ],
      "intel": "Detects certutil decode usage, which may support legitimate certificate workflows or payload transformation.",
      "cases": [
        {
          "label": "Synthetic matching event",
          "expected": true,
          "event": {
            "Image": "C:\\Windows\\System32\\certutil.exe",
            "CommandLine": "certutil.exe -decode LAB_INPUT LAB_OUTPUT"
          }
        },
        {
          "label": "Synthetic non-matching event",
          "expected": false,
          "event": {
            "Image": "C:\\Windows\\System32\\certutil.exe",
            "CommandLine": "certutil.exe -store My"
          }
        },
        {
          "label": "Missing core telemetry",
          "expected": false,
          "event": {
            "Host": "lab-01"
          }
        }
      ],
      "rule": {
        "title": "Certutil decode operation",
        "id": "793c7866-ac98-520e-9b90-59d38c2e40ef",
        "status": "experimental",
        "description": "Detects certutil decode usage, which may support legitimate certificate workflows or payload transformation.",
        "author": "Hareesh Haridas — SigmaForge portfolio",
        "logsource": {
          "product": "windows",
          "category": "process_creation"
        },
        "detection": {
          "selection": {
            "Image|endswith": "\\certutil.exe",
            "CommandLine|contains": " -decode "
          },
          "condition": "selection"
        },
        "falsepositives": [
          "Certificate management and legitimate file conversions"
        ],
        "level": "medium",
        "tags": [
          "attack.defense_evasion",
          "attack.t1140"
        ]
      }
    },
    {
      "slug": "mac-applescript",
      "technique": "T1059.002",
      "tactic": "Execution",
      "triage": "Validate script contents, parent app, source and subsequent access; review approved automation.",
      "keywords": [
        "applescript",
        "osascript",
        "macos"
      ],
      "intel": "Hunt seed for osascript executing a user-supplied inline script.",
      "cases": [
        {
          "label": "Synthetic matching event",
          "expected": true,
          "event": {
            "Image": "/usr/bin/osascript",
            "CommandLine": "osascript -e LAB_SCRIPT"
          }
        },
        {
          "label": "Synthetic non-matching event",
          "expected": false,
          "event": {
            "Image": "/usr/bin/osascript",
            "CommandLine": "osascript /opt/lab/approved.scpt"
          }
        },
        {
          "label": "Missing core telemetry",
          "expected": false,
          "event": {
            "Host": "lab-01"
          }
        }
      ],
      "rule": {
        "title": "AppleScript command interpreter",
        "id": "f82008af-57d1-5404-8265-286afaaf28c3",
        "status": "experimental",
        "description": "Hunt seed for osascript executing a user-supplied inline script.",
        "author": "Hareesh Haridas — SigmaForge portfolio",
        "logsource": {
          "product": "macos",
          "category": "process_creation"
        },
        "detection": {
          "selection": {
            "Image|endswith": "/osascript",
            "CommandLine|contains": " -e "
          },
          "condition": "selection"
        },
        "falsepositives": [
          "Automation workflows and application integrations"
        ],
        "level": "low",
        "tags": [
          "attack.execution",
          "attack.t1059.002"
        ]
      }
    },
    {
      "slug": "aws-secret-read",
      "technique": "T1555.006",
      "tactic": "Credential Access",
      "triage": "Baseline by principal and secret; aggregate volume and validate authorization, source and subsequent use. Check error fields separately.",
      "keywords": [
        "secrets manager",
        "secret retrieval",
        "getsecretvalue",
        "aws"
      ],
      "intel": "A lab signal involves a Secrets Manager retrieval API call. Establish baseline and check the error field before calling it successful.",
      "cases": [
        {
          "label": "Synthetic matching event",
          "expected": true,
          "event": {
            "eventSource": "secretsmanager.amazonaws.com",
            "eventName": "GetSecretValue"
          }
        },
        {
          "label": "Synthetic non-matching event",
          "expected": false,
          "event": {
            "eventSource": "secretsmanager.amazonaws.com",
            "eventName": "ListSecrets"
          }
        },
        {
          "label": "Missing core telemetry",
          "expected": false,
          "event": {
            "Host": "lab-01"
          }
        }
      ],
      "rule": {
        "title": "AWS Secrets Manager secret retrieval",
        "id": "eb19c7ef-380b-5942-8d41-deb07054d7ef",
        "status": "experimental",
        "description": "Detects individual Secrets Manager GetSecretValue API calls as a hunt seed, not bulk access.",
        "author": "Hareesh Haridas — SigmaForge portfolio",
        "logsource": {
          "product": "aws",
          "service": "cloudtrail"
        },
        "detection": {
          "selection": {
            "eventSource": "secretsmanager.amazonaws.com",
            "eventName": "GetSecretValue"
          },
          "condition": "selection"
        },
        "falsepositives": [
          "Normal application secret retrieval and rotation"
        ],
        "level": "low",
        "tags": [
          "attack.credential_access",
          "attack.t1555.006"
        ]
      }
    },
    {
      "slug": "aws-trail-stop",
      "technique": "T1562.008",
      "tactic": "Defense Evasion",
      "triage": "Review caller identity, source, change approval, API outcome and alternative audit coverage.",
      "keywords": [
        "cloudtrail",
        "stoplogging",
        "delete trail"
      ],
      "intel": "Detects calls to stop or delete CloudTrail trails; success requires error-field review.",
      "cases": [
        {
          "label": "Synthetic matching event",
          "expected": true,
          "event": {
            "eventSource": "cloudtrail.amazonaws.com",
            "eventName": "StopLogging"
          }
        },
        {
          "label": "Synthetic non-matching event",
          "expected": false,
          "event": {
            "eventSource": "cloudtrail.amazonaws.com",
            "eventName": "DescribeTrails"
          }
        },
        {
          "label": "Missing core telemetry",
          "expected": false,
          "event": {
            "Host": "lab-01"
          }
        }
      ],
      "rule": {
        "title": "AWS CloudTrail logging change",
        "id": "1f02e083-0ece-5628-a727-dc93c122bff9",
        "status": "experimental",
        "description": "Detects calls to stop or delete CloudTrail trails; success requires error-field review.",
        "author": "Hareesh Haridas — SigmaForge portfolio",
        "logsource": {
          "product": "aws",
          "service": "cloudtrail"
        },
        "detection": {
          "selection": {
            "eventSource": "cloudtrail.amazonaws.com",
            "eventName": [
              "StopLogging",
              "DeleteTrail"
            ]
          },
          "condition": "selection"
        },
        "falsepositives": [
          "Authorized infrastructure change"
        ],
        "level": "high",
        "tags": [
          "attack.defense_evasion",
          "attack.t1562.008"
        ]
      }
    },
    {
      "slug": "web-request-uri",
      "technique": "T1190",
      "tactic": "Initial Access",
      "triage": "Correlate external request, server-generated outbound traffic, application logs and impact. Do not infer execution from the external status.",
      "keywords": [
        "ssrf",
        "request_uri",
        "keycloak",
        "oidc"
      ],
      "intel": "Hunt seed for authorization requests referencing local or metadata services; mapping is context dependent.",
      "cases": [
        {
          "label": "Synthetic matching event",
          "expected": true,
          "event": {
            "path": "/realms/lab/protocol/openid-connect/auth",
            "request_uri": "http://127.0.0.1/lab-placeholder"
          }
        },
        {
          "label": "Synthetic non-matching event",
          "expected": false,
          "event": {
            "path": "/realms/lab/protocol/openid-connect/auth",
            "request_uri": "https://example.org/request-object"
          }
        },
        {
          "label": "Missing core telemetry",
          "expected": false,
          "event": {
            "Host": "lab-01"
          }
        }
      ],
      "rule": {
        "title": "OIDC request_uri anomaly",
        "id": "3af1c5a7-e560-5c83-8da9-93b39a64f6bc",
        "status": "experimental",
        "description": "Hunt seed for authorization requests referencing local or metadata services; mapping is context dependent.",
        "author": "Hareesh Haridas — SigmaForge portfolio",
        "logsource": {
          "product": "webserver",
          "service": "access"
        },
        "detection": {
          "selection": {
            "path|contains": "/protocol/openid-connect/auth",
            "request_uri|contains": [
              "127.0.0.1",
              "localhost",
              "169.254.169.254"
            ]
          },
          "condition": "selection"
        },
        "falsepositives": [
          "Approved local development or integration checks"
        ],
        "level": "medium",
        "tags": [
          "attack.initial_access",
          "attack.t1190"
        ]
      }
    },
    {
      "slug": "linux-ssh-failure",
      "technique": "T1110",
      "tactic": "Credential Access",
      "triage": "Aggregate failures by source and account, correlate subsequent success, approved access and session activity.",
      "keywords": [
        "ssh",
        "password failure",
        "brute force"
      ],
      "intel": "Detects a failed SSH password authentication record; correlation is required to identify brute force.",
      "cases": [
        {
          "label": "Synthetic matching event",
          "expected": true,
          "event": {
            "message": "Failed password for labuser from 192.0.2.10 port 12345 ssh2"
          }
        },
        {
          "label": "Synthetic non-matching event",
          "expected": false,
          "event": {
            "message": "Accepted publickey for labuser from 192.0.2.10 port 12345 ssh2"
          }
        },
        {
          "label": "Missing core telemetry",
          "expected": false,
          "event": {
            "Host": "lab-01"
          }
        }
      ],
      "rule": {
        "title": "Linux SSH authentication failure",
        "id": "25557d7c-1761-5af1-890a-336af69c9002",
        "status": "experimental",
        "description": "Detects a failed SSH password authentication record; correlation is required to identify brute force.",
        "author": "Hareesh Haridas — SigmaForge portfolio",
        "logsource": {
          "product": "linux",
          "service": "sshd"
        },
        "detection": {
          "selection": {
            "message|contains": "Failed password for"
          },
          "condition": "selection"
        },
        "falsepositives": [
          "User password errors and monitoring probes"
        ],
        "level": "low",
        "tags": [
          "attack.credential_access",
          "attack.t1110"
        ]
      }
    }
  ],
  "version": "0.1.0",
  "tests": 39,
  "conversions": 39
};
