from collections import Counter
ip_activity = {}

with open("auth.log", "r") as file:
    for line in file:
        if "from " not in line:
            continue

        ip = line.split("from ")[-1].strip()

        if ip not in ip_activity:
            ip_activity[ip] = {
                "failed": 0,
                "success": 0
            }

        if "Failed password" in line:
            ip_activity[ip]["failed"] += 1

        elif "Accepted password" in line:
            ip_activity[ip]["success"] += 1
failed_ips = Counter()
successful_logins = 0

with open("auth.log", "r") as file:
    for line in file:
        if "Failed password" in line:
            ip = line.split("from ")[-1].strip()
            failed_ips[ip] += 1

        elif "Accepted password" in line:
            successful_logins += 1

print("\n===== LOGIN SECURITY REPORT =====")

print(f"Successful logins: {successful_logins}")
print(f"Failed login attempts: {sum(failed_ips.values())}")

print("\nFailed attempts by IP:")

for ip, count in failed_ips.items():
    print(f"{ip} -> {count} attempts")
print("\n===== RISK CLASSIFICATION =====")

for ip, count in failed_ips.items():
    if count >= 5:
        risk = "HIGH"
    elif count >= 3:
        risk = "MEDIUM"
    else:
        risk = "LOW"

    print(f"{ip} | Attempts: {count} | Risk: {risk}")
print("\nPotentially suspicious IPs:")

for ip, count in failed_ips.items():
    if count >= 3:
        print(f"ALERT: {ip} had {count} failed attempts!")
with open("security_report.txt", "w") as report:
    report.write("===== SECURITY REPORT =====\n")
    report.write(f"Successful logins: {successful_logins}\n")
    report.write(f"Failed attempts: {sum(failed_ips.values())}\n")

    for ip, count in failed_ips.items():
        report.write(f"{ip}: {count} failed attempts\n")

print("\nReport saved to security_report.txt")
import csv

with open("security_report.csv", "w", newline="") as file:
    writer = csv.writer(file)

    writer.writerow(["IP Address", "Failed Attempts", "Risk Level"])

    for ip, count in failed_ips.items():
        if count >= 5:
            risk = "HIGH"
        elif count >= 3:
            risk = "MEDIUM"
        else:
            risk = "LOW"

        writer.writerow([ip, count, risk])

print("CSV report saved successfully!")
print("\n===== AUTHENTICATION ANOMALY DETECTION =====")

for ip, count in failed_ips.items():
    if count >= 5:
        print(f"ALERT: {ip} has {count} failed attempts!")

        print("Investigate authentication activity.")
print("\n===== LOGIN CORRELATION =====")

for ip, activity in ip_activity.items():
    if activity["failed"] >= 5 and activity["success"] >= 1:
        print(f"PRIORITY ALERT: {ip}")
        print(f"Failed logins: {activity['failed']}")
        print(f"Successful logins: {activity['success']}")
        print("Action: Investigate this authentication activity.")
