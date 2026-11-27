Phishing Triage and Layered Defense Simulator

Description: Build a tool that analyzes phishing emails and then estimates how well a set of defense layers would stop them.

•Input: Email files as text (headers and body, with attachments described only by name and type), and a layer configuration (email filter rules, user training level, application control, antivirus detection rate, segmentation).

•Output: Risk score and evidence per email, user advice, and the chance that an attack passes all layers, before and after training.

•Features:
  •Header checks (sender and Reply-To mismatch, authentication results) and link checks (look-alike domains, text versus real address).
  •Simulation of the layers for each phishing email (for example 10,000 runs) with a chart of where attacks stop.
  •Comparison of two configurations, such as untrained and trained users.
  
•Core target: Classify at least 18 of 20 test emails correctly and compute the pass-through rate for two configurations.

•Stretch goals: Domain similarity score, quiz mode for users.

•Test data : 20 emails (12 phishing, 8 genuine) and two layer configuration files.

•Expected Outcome: A tool that shows why awareness and layered defense work together.

•Comparison: SpamAssassin scores mail but does not show how defense layers combine, and GoPhish only runs campaigns.

--------------------------------------------------------------

Hackathon Session Instructions

Output	Working demo, source code, and a 10-minute presentation followed by Individual VIVA.
2. Instructions for students

    1.	Work in your assigned team and on your assigned problem only.
    2.	Use the lab Internet to download tools, libraries and documentation. No software needs to be installed before the session.
    3.	Use only the sample data and benign simulators. Do not use or write real malware.
    4.	Run your code inside a virtual machine or container where the problem involves suspicious files or behavior.
    5.	Do not upload personal or confidential data to any online service.
    6.	Use open-source libraries only, and name them in your README. Do not copy another team's work.
    7.	Keep to the time plan below and save your work often.

3. Evaluation
Criterion	Marks
Working features	20
Detection or analysis quality	10
Dashboard or report clarity	5
Documentation	5
Viva 	10
Total	50

4. Compliance requirements (from the circular of 22 September 2026)
The circular is titled 'Directions and Action Points from the Dean Academics' Campus Visit: Strict Compliance'. It must be followed without fail. Applied to this session:

2.	Documentation to be collected and submitted to the DCoE:
o	Presentation and documentation of each team (slides, README and source code).
