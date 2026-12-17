"""Templates for genuine bank, delivery and service messages in India: the messages most easily mistaken for scams."""
import itertools, random

BANKS = ["SBI", "HDFC Bank", "ICICI Bank", "Axis Bank", "PNB", "Kotak Bank", "Bank of Baroda", "Canara Bank", "Paytm Payments Bank", "IDFC FIRST Bank"]
NAMES = ["RAMESH KUMAR", "AMIT SHARMA", "Sharma Store", "BigBasket", "Swiggy", "Zomato", "IRCTC", "Reliance Fresh", "Suresh Yadav", "Priya Singh"]
SHOPS = ["Amazon", "Flipkart", "Myntra", "Meesho", "Blue Dart", "India Post", "Delhivery", "DTDC"]

TRAIN = """
Dear Customer, your A/c {n} is debited by Rs {m} on 12-Dec-26 trf to {p} Ref {n}. If not done by you, call 1800111109 -{b}
Rs {m} credited to your {b} A/c XX{n} by {p} via UPI. Available balance Rs {m}
{b}: Rs {m} spent on your credit card ending {n} at {p}. Not you? SMS BLOCK {n} to 567676
OTP for your transaction of Rs {m} at {p} is {n}. Valid for 10 minutes. Do not share it with anyone. {b} never asks for OTP
{n} is your OTP to login to {b} net banking. Never share OTP with anyone
Your {b} credit card statement is ready. Total due Rs {m}, minimum due Rs {m}. Due date 05 Jan
Dear Customer, your EMI of Rs {m} for loan {n} is due on 5th. Please keep sufficient balance in your account. {b}
Cash withdrawal of Rs {m} from A/c XX{n} at ATM on 11 Dec. Avl bal Rs {m} -{b}
Your FD of Rs {m} with {b} has matured and is credited to your account
Payment of Rs {m} to {p} is successful. UPI transaction ID {n}
{p} has requested Rs {m} from you on Google Pay
Your KYC is verified. You can now use all {b} services
Dear Customer, KYC update for your account is due. Please visit your nearest {b} branch with your documents
{b} will never ask for your PIN, OTP or password. Do not click on links from unknown senders
Your debit card ending {n} has been blocked as per your request. Call our branch for a new card -{b}
Your {s} order has been shipped. Track it in the app
Your {s} package will be delivered today by 9 PM. Please keep Rs {m} ready for cash on delivery
Delivered: your {s} package was handed to you. Rate your experience in the app
Your {s} return is picked up. Refund of Rs {m} will reach your account in 3 to 5 days
Share OTP {n} with the {s} delivery agent to receive your package
Your electricity bill of Rs {m} for December is generated. Due date 25 Dec. Pay from the official app or office
Payment of Rs {m} received towards your electricity bill. Consumer no {n}. Thank you
Power supply in your area will be off from 10 AM to 2 PM tomorrow for maintenance
Your Airtel recharge of Rs {m} is successful. Validity 84 days, 2 GB per day
Your Jio plan expires tomorrow. Recharge now from the MyJio app to keep enjoying services
50% of your daily data is used
PNR {n}, train 12562, 20 Dec, coach B3 berth 21, chart prepared. Happy journey IRCTC
Your income tax return for AY 2026-27 has been processed. Refund of Rs {m} is credited to your bank account
Aadhaar authentication was successful at {b} on 11 Dec. UIDAI
EPFO: your contribution of Rs {m} for November is credited to your passbook
Your LIC premium of Rs {m} is due on 28 Dec. Pay at branch or through the official portal
आपके खाते XX{n} से {m} रुपये निकाले गए। उपलब्ध शेष {m} रुपये। {b}
आपके खाते XX{n} में {m} रुपये जमा हुए। {b}
{n} आपका ओटीपी है। इसे किसी को न बताएं। {b}
आपका बिजली बिल {m} रुपये है। अंतिम तिथि 25 दिसंबर। कृपया समय पर भुगतान करें
आपका {s} ऑर्डर आज पहुंच जाएगा
आपका रिचार्ज सफल रहा। वैधता 28 दिन
प्रिय ग्राहक, केवाईसी अपडेट के लिए कृपया अपनी नजदीकी {b} शाखा में जाएं
गैस सिलेंडर बुकिंग संख्या {n} दर्ज हो गई है। 3 दिन में डिलीवरी होगी
""".strip().split("\n")

TEST = """
{b}: UPI mandate of Rs {m} towards {p} is set up successfully. Next debit on 1 Jan
Alert: you have added a new payee {p} in {b} net banking. If this was not you, call us
Your cheque no {n} for Rs {m} has been cleared. {b}
{b} branches will remain closed on 25 December. Use mobile banking for urgent work
Your credit limit has been increased to Rs {m}. {b}
We tried to deliver your {s} parcel today but nobody was at home. We will try again tomorrow
Your {s} refund of Rs {m} has been processed to your original payment method
Dear consumer, meter reading for this month is done. Units 212, amount Rs {m}
Your SIM has been activated. Welcome to Airtel
Dear parent, school fees of Rs {m} for January are due by 10 Jan. Pay at the school office
आपकी {b} शाखा कल बंद रहेगी
आपके खाते में गैस सब्सिडी के {m} रुपये जमा कर दिए गए हैं
""".strip().split("\n")

def fill(templates, count, seed):
    r = random.Random(seed)
    out = []
    for t in itertools.islice(itertools.cycle(templates), count):
        while "{" in t:
            t = (t.replace("{b}", r.choice(BANKS), 1).replace("{p}", r.choice(NAMES), 1).replace("{s}", r.choice(SHOPS), 1)
                  .replace("{m}", f"{r.randint(20, 90000):,}", 1).replace("{n}", str(r.randint(1000, 999999)), 1))
        out.append(t)
    return out
