**GUARDSEC ANTI-VIRUS SCANNER:**\
**What is Guardsec?:**\
      As the name suggests Guardsec(Guardsecurity) is a cybersecurity tool which can be used for scanning viruses and other
threats(spyware,malware,etc).Engineered for depth and speed, Guardrec utilizes structural file inspection and low-level Windows APIs 
to identify anomalies and isolate threats without system disruption.

**What contains in Guardsec**:\
       The frontend GUI is made using **python**(such libraries used are customtkinker,os,etc)
       The **"Anti-virus"** logic/scanner engine is made using C and **C++** so that its possible for windows junction or other preventions
       from stopping the scanner

**More**:
    When executed with admin permissions, the engine activates Windows **SeBackupPrivilege** (Backup Semantics) tokens. 
    This grants the scanner low-level read access to highly protected administrative dir's and restrict sys volumes.  
    P.S also has shanon's enthropy system and network killers(cuts net) if a virus is found(may have bugs)
    also has **quarintine** section

**requirements**:
Needs Windows 10+ (32/64 bit arc)
the C++ code is already compiled via pyinstaller so nothing external is needed.

Anw that's all for this scanner this is one of my larger projects i am working on(in cybersec projects field) and hope to make this a Officialsoftware(wont happen)

~Kev1inmates



