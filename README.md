# DAfinder
100% vibe coding script for quick search of domain administrators and obtaining SID

## Usage

```
python3 DAfinder.py \
 --dc dc01.corp.local \
  --domain CORP \
  --user user \
  --password 'StrongPass123!' \
  --base-dn "DC=corp,DC=local" \
  --use-ldaps
```

```
[+] Administrator
    sAMAccountName: Administrator
    DN: CN=Administrator,CN=Users,DC=corp,DC=local
    SID: S-1-5-21-319531236-4151233033-1512365995-500

[+] Domain Admins DN: CN=Domain Admins,CN=Users,DC=corp,DC=local
[+] Found 9 members

001. john.doe.adm
     UPN: john.doe.adm@corp.com
     DN : CN=John Doe Adm,OU=ADM,OU=ServiceAccounts,DC=corp,DC=local
     OC : top,person,organizationalPerson,user
     SID: S-1-5-21-3191115916-4151113033-1584111995-41764

....
```