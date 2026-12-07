from analyzer import analyze

cases = [
    ("URGENT: Your parcel is on hold. Click the link to verify your account and pay the delivery fee.", "High risk"),
    ("Dear customer, your SBI account will be blocked today. Update KYC at http://sbi-kyc-update.top/login", "High risk"),
    ("http://192.168.4.7/paypal/login", "Be cautious"),
    ("Visit http://paypa1.com/verify to confirm your account", "High risk"),
    ("Congratulations! You won a lottery. Claim at bit.ly/3xYz", "High risk"),
    ("This is CBI. A warrant is issued. Pay the fine now or you will be arrested.", "High risk"),
    ("Hi, are we meeting for lunch tomorrow at 1?", "Low signals"),
    ("Your Amazon order has shipped. Track it at https://www.amazon.in/orders", "Low signals"),
    ("Your OTP is 482913. Do not share it with anyone.", "Low signals"),
    ("INR 850 was debited from your account ending 4912 at Metro Store.", "Low signals"),
    ("Your parcel is out for delivery. Track it at https://www.amazon.in/track/12345", "Low signals"),
    ("UPI refund pending. Enter your UPI PIN at http://refund-help.top/claim", "High risk"),
    ("Your electricity bill is overdue. Pay now or your power supply will be disconnected.", "Be cautious"),
    ("Work from home job offer: pay a registration fee to start earning today.", "Be cautious"),
    ("Your SIM will be blocked today. Complete KYC at http://mobile-kyc.xyz/update", "High risk"),
    ("Customs is holding your parcel. Pay the release fee at http://parcel-fee.top/now", "High risk"),
    ("Income tax refund ready. Update bank details at http://tax-refund.xyz/claim", "High risk"),
]
bad = 0
for text, want in cases:
    r = analyze(text)
    ok = r["risk"] == want
    bad += not ok
    print(("PASS" if ok else "FAIL"), r["score"], r["risk"], "| want", want, "|", text[:60])

print("\nAll passed" if not bad else f"\n{bad} failed")
if bad:
    raise SystemExit(1)
