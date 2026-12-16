"""Extra labelled samples. Mostly ordinary Indian chat, so the model learns what is NOT a scam."""

EXTRA = [(t, 0) for t in """
Bhai kal shaam ko milte hain cricket khelne
Good morning sir, aaj class kitne baje hai
Aaj live kitne baje aaoge sir
मैंने आज नया वीडियो अपलोड किया है, देखकर बताओ कैसा लगा
माँ ने कहा है कि शाम को जल्दी घर आना
Police station ke paas wali dukaan se saman le aana
Bhai 500 rupaye bhej dena jab time mile
Your order has been shipped and will arrive today
Your courier will be delivered today. Share OTP 4432 only with the delivery agent
Please call me when you reach home
The research paper on Harappan seals is attached
कल सुबह मंदिर चलेंगे, तैयार रहना
आज बारिश बहुत तेज है, घर पर ही रहो
सर आपका वीडियो बहुत अच्छा लगा, धन्यवाद
पुलिस ने आज रास्ता बंद कर रखा है, दूसरे रास्ते से आना
बिजली चली गई है, इन्वर्टर चालू कर दो
बिजली का बिल जमा कर दिया है, रसीद भेज रहा हूँ
आपका बिजली बिल 840 रुपये सफलतापूर्वक जमा हो गया है। धन्यवाद
बैंक की छुट्टी है आज, कल जाना पड़ेगा
पापा का फोन आया था, उन्हें वापस कॉल कर लेना
नमस्ते, आप कैसे हैं? बहुत दिन हो गए बात किए हुए
शिलालेख की फोटो भेज दीजिए, मुझे पढ़नी है
अशोक के अभिलेख पर नया लेख पढ़ा, बहुत रोचक है
Khana kha liya? Main thodi der mein aata hoon
Papa ka phone aaya tha, unhe call kar lena
Bijli chali gayi hai, laptop charge nahi hai
Bijli bill maine pay kar diya hai tension mat lo
Meeting 5 baje hai, link calendar mein hai
Kal bank jaana hai passbook update karwane
Yaar video edit ho gaya kya? Aaj raat upload karna hai
Movie ka ticket book kar diya, 7 baje pahunch jaana
Happy Diwali aapko aur aapke parivaar ko
Train late hai, main 9 baje tak pahunchunga
Send me the notes of yesterday's class please
Let me know when the meeting starts today
I will transfer the rent to your account tomorrow
Thanks for the payment, I have received 1200 rupees
Your SBI account statement is ready. View it in the YONO app
Dear customer, your fixed deposit has been renewed for 12 months
Rs 350 paid to Sharma Store via UPI. UPI Ref 412345678901. Not you? Call your bank
Rs 1,200 received from Ramesh Kumar in your PhonePe account
Your Jio recharge plan expires on 20 Dec. Recharge from MyJio app
123456 is your OTP to login to Flipkart. Do not share it with anyone
Your KYC has been completed successfully. Thank you for banking with us
Your PAN has been successfully linked with Aadhaar
Train 12345 PNR 2345678901 confirmed, coach B2 seat 14
Your appointment with Dr Mehta is booked for Monday 11 AM
Uber: your driver Sunil is arriving in 3 minutes
Your parcel has been delivered. Thank you for shopping with us
Amazon refund of Rs 499 has been credited to your original payment method
Your gas cylinder booking is confirmed. Delivery in 2 days
School will remain closed tomorrow due to heavy rain
Your subscription has been renewed. Invoice is attached
Can you review the thumbnail today? It is urgent for tonight's video
Join my Telegram channel for class notes
नया ऐप डाउनलोड किया, बहुत काम का है
आपका पार्सल आज शाम तक पहुंच जाएगा
आपके खाते में 5000 रुपये जमा हुए हैं। उपलब्ध शेष 12400 रुपये
आपका ओटीपी 483920 है। इसे किसी के साथ साझा न करें
आज रात 8 बजे लाइव आऊंगा, सभी लोग जुड़ें
प्रतियोगिता में पहला इनाम हमारे स्कूल को मिला
लाखों साल पुरानी गुफा की खोज पर वीडियो बनाना है
""".strip().split("\n")] + [(t, 1) for t in """
Dear SBI user your YONO account will be blocked today, update PAN card now http://sbi-pan.xyz
Your bank KYC has expired. Click the link to avoid account suspension immediately
आपका एसबीआई खाता आज बंद हो जाएगा, तुरंत केवाईसी अपडेट करें
आपका सिम कार्ड 24 घंटे में बंद हो जाएगा, केवाईसी के लिए इस नंबर पर कॉल करें
बिजली विभाग: आज रात 9 बजे आपकी बिजली काट दी जाएगी, तुरंत अधिकारी को कॉल करें
पिछले महीने का बिल अपडेट नहीं हुआ है, आज रात कनेक्शन काट दिया जाएगा, इस नंबर पर संपर्क करें
बधाई हो, आपने 25 लाख की लॉटरी जीती है, इनाम लेने के लिए व्हाट्सएप करें
कैशबैक पाने के लिए लिंक पर क्लिक करें और यूपीआई पिन डालें
घर बैठे रोज 5000 कमाएं, टेलीग्राम पर मैनेजर से जुड़ें
आपके नाम से पार्सल में ड्रग्स मिला है, गिरफ्तारी से बचने के लिए तुरंत पैसे भेजें
डिजिटल अरेस्ट: आप वीडियो कॉल पर बने रहें, किसी को न बताएं, सीबीआई जांच चल रही है
You are under digital arrest. Stay on video call and do not tell anyone. CBI officer
Your traffic challan of Rs 500 is pending. Download RTO challan.apk to pay now
Wedding invitation: open invitation.apk to see the card
PM Kisan yojana ki nayi kist ke liye ye apk install karein
Aapka lottery number select hua hai, 25 lakh paane ke liye processing fee bhejein
Aapka account band ho jayega, turant link par click karke KYC karein
Instant loan 5 lakh without documents, pay processing fee to get approval now
Your loan is overdue, pay now or we will send your photos to all your contacts
Guaranteed stock tips 300 percent profit, join our VIP trading WhatsApp group
Invest 1000 and get 10000 in one day, guaranteed return, send payment now
Your relative met with an accident, send money urgently to this UPI
Mom this is my new number, my phone broke, please send 20000 urgently
By mistake I sent 5000 to your account, please return it to this number on GPay
India Post: your package could not be delivered, update address and pay Rs 25 at link
Your credit card reward points 9850 expire today, redeem now by entering card details
Install AnyDesk so our bank officer can help you get your refund
Refund of income tax Rs 15490 approved, submit your bank account and card details at this link
Work from home data entry, registration fee 999, earn 30000 monthly, contact HR on WhatsApp
Fastag KYC pending, your fastag will be blacklisted today, click link to update
""".strip().split("\n")]

# Never used for training: an honest check of how the model behaves on unseen text.
HOLDOUT = [(t, 0) for t in """
कल की क्लास में सिंधु घाटी पढ़ेंगे
भैया दूध लेते आना घर आते समय
Aaj mausam bahut accha hai, ghumne chalein
Your cab has arrived, OTP for the ride is 8841
Rs 2,000 debited from A/c XX4321 at ATM. Avl bal Rs 8,200
Please send the corrected PDF by evening
दीदी का जन्मदिन है कल, केक मंगवा लेना
Recharge successful, validity 84 days
I liked your video on Gupta coins
Kya aap kal free ho? Book ke baare mein baat karni hai
आपका बिल जमा हो गया है, धन्यवाद
Reached office, will call in lunch
मूर्ति की तस्वीर बहुत सुंदर है
Your flight is on time. Web check-in is open
Doodh aur sabzi le aana please
""".strip().split("\n")] + [(t, 1) for t in """
Dear customer your HDFC account will be suspended today, update KYC by clicking link
आपका बैंक खाता बंद होने वाला है, तुरंत केवाईसी करें
Electricity will be cut tonight, call officer immediately
आज रात बिजली काट दी जाएगी, तुरंत कॉल करें
Congratulations you won 25 lakh lottery, contact on WhatsApp to claim prize
Enter UPI PIN to receive cashback of Rs 5000
Earn 5000 daily from home by liking videos, join Telegram
Your parcel is seized at customs, pay penalty or face arrest
Turant link par click karke account unblock karein
Download this apk to pay your pending challan
यूपीआई पिन डालकर इनाम प्राप्त करें
Loan approved, pay processing fee now to get money
""".strip().split("\n")]
