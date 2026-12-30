#!/usr/bin/env python3
"""Read a company's tech stack from public DNS. No API keys, no cost.

  techstack.py example.com                    full report for one or more domains
  techstack.py a.com b.com --json            machine-readable
  techstack.py --csv list.csv --col domain --out enriched.csv
                                             append stack columns to a list
  --quick   MX + TXT + DMARC + NS only (default for CSV runs)
  --deep    also probe subdomains and DKIM selectors (default for named domains)
  --site    also read the website for CRM forms and scripts (default for named domains)
  --no-site DNS only: nothing touches the company's own servers

Every tool reported carries the record or page that proves it.
"""
import argparse, csv, json, re, subprocess, sys
from concurrent.futures import ThreadPoolExecutor

import webcheck

RESOLVERS = ["8.8.8.8", "1.1.1.1"]  # Quad9 times out under load

# ---------- signature tables: (substring, tool) ----------
MX_INBOX = [
    ("google.com", "Google Workspace"), ("googlemail.com", "Google Workspace"),
    ("protection.outlook.com", "Microsoft 365"), ("zoho", "Zoho Mail"),
    ("secureserver.net", "GoDaddy Mail"), ("titan.email", "Titan Mail"),
    ("messagingengine.com", "Fastmail"), ("protonmail.ch", "Proton Mail"),
    ("emailsrvr.com", "Rackspace Mail"), ("rediffmailpro", "Rediffmail Pro"),
    ("yandex", "Yandex Mail"), ("awsapps.com", "Amazon WorkMail"),
    ("mx.cloudflare.net", "Cloudflare Email Routing"), ("improvmx", "ImprovMX forwarding"),
    ("forwardemail.net", "Forward Email"), ("mailgun.org", "Mailgun inbound"),
    ("mxroute", "MXroute"), ("hostinger", "Hostinger Mail"), ("icloud.com", "iCloud Mail"),
]
MX_GATEWAY = [
    ("pphosted.com", "Proofpoint"), ("ppe-hosted.com", "Proofpoint Essentials"),
    ("mimecast", "Mimecast"), ("barracudanetworks", "Barracuda"), ("iphmx.com", "Cisco IronPort"),
    ("trendmicro", "Trend Micro"), ("sophos", "Sophos"), ("messagelabs", "Symantec MessageLabs"),
    ("fireeyecloud", "Trellix/FireEye"), ("mailcontrol.com", "Forcepoint"),
    ("antispamcloud", "SpamExperts"), ("mxthunder", "SpamHero"), ("hornetsecurity", "Hornetsecurity"),
    ("avanan", "Avanan"), ("abnormalsecurity", "Abnormal Security"),
]
SPF = [
    ("_spf.google.com", "Google Workspace"), ("spf.protection.outlook.com", "Microsoft 365"),
    ("salesforce.com", "Salesforce"), ("salesmatemail.com", "Salesmate"), ("exacttarget.com", "Salesforce Marketing Cloud"),
    ("pardot.com", "Pardot"), ("hubspotemail.net", "HubSpot"), ("zendesk.com", "Zendesk"),
    ("mcsv.net", "Mailchimp"), ("mandrillapp.com", "Mandrill (Mailchimp transactional)"),
    ("sendgrid.net", "SendGrid"), ("mailgun.org", "Mailgun"), ("amazonses.com", "Amazon SES"),
    ("freshdesk.com", "Freshdesk"), ("freshemail.io", "Freshworks"), ("freshsales", "Freshsales"),
    ("mtasv.net", "Postmark"), ("zoho", "Zoho"), ("zcsend.net", "Zoho Campaigns"),
    ("intercom.io", "Intercom"), ("mktomail.com", "Marketo"), ("atlassian.net", "Atlassian (Jira Service Mgmt)"),
    ("helpscoutemail.com", "Help Scout"), ("sparkpostmail.com", "SparkPost"),
    ("brevo.com", "Brevo"), ("sendinblue.com", "Brevo"), ("klaviyo", "Klaviyo"),
    ("customeriomail.com", "Customer.io"), ("mailjet.com", "Mailjet"), ("elasticemail.com", "Elastic Email"),
    ("pepipost", "Netcore/Pepipost"), ("netcorecloud", "Netcore"), ("stspg-customer.com", "Statuspage"),
    ("qualtrics.com", "Qualtrics"), ("greenhouse.io", "Greenhouse"), ("firebasemail.com", "Firebase Auth"),
    ("shopify.com", "Shopify"), ("mailchannels.net", "MailChannels"), ("activecampaign", "ActiveCampaign"),
    ("emsd1.com", "ActiveCampaign"), ("constantcontact.com", "Constant Contact"), ("cmail", "Campaign Monitor"),
    ("createsend.com", "Campaign Monitor"), ("messagelabs.com", "Symantec MessageLabs"),
    ("pphosted.com", "Proofpoint"), ("mimecast", "Mimecast"), ("secureserver.net", "GoDaddy"),
    ("outreach.io", "Outreach"), ("salesloft.com", "Salesloft"), ("gappssmtp.com", "Google Workspace"),
    ("servicenow.com", "ServiceNow"), ("workday", "Workday"), ("docusign.net", "DocuSign"),
    ("kekahr", "Keka HR"), ("keka.com", "Keka HR"), ("darwinbox", "Darwinbox"), ("razorpay", "Razorpay"),
    ("msg91", "MSG91"), ("mailmodo", "Mailmodo"), ("moengage", "MoEngage"), ("clevertap", "CleverTap"),
    ("webengage", "WebEngage"), ("icontact", "iContact"), ("emailoctopus", "EmailOctopus"),
    ("beehiiv", "beehiiv"), ("loops.so", "Loops"), ("resend", "Resend"), ("smtp2go", "SMTP2GO"),
    ("turbo-smtp", "turboSMTP"), ("mailersend", "MailerSend"), ("mlsend", "MailerLite"),
    ("bigrock", "BigRock hosting"), ("hostinger", "Hostinger"), ("websitewelcome", "HostGator"),
    ("bluehost", "Bluehost"), ("oracle", "Oracle"), ("netsuite", "NetSuite"), ("sap", "SAP"),
    ("gupshup", "Gupshup"), ("apollo", "Apollo.io"), ("lemlist", "lemlist"), ("instantly", "Instantly"),
    ("smartlead", "Smartlead"), ("reply.io", "Reply.io"), ("mixmax", "Mixmax"), ("front", "Front"),
    ("gorgias", "Gorgias"), ("kustomer", "Kustomer"), ("bamboohr", "BambooHR"), ("lever.co", "Lever"),
    ("ashbyhq", "Ashby"), ("workable", "Workable"), ("typeform", "Typeform"), ("calendly", "Calendly"),
    ("chargebee", "Chargebee"), ("stripe.com", "Stripe"), ("xero.com", "Xero"), ("quickbooks", "QuickBooks"),
    ("intuit.com", "Intuit"), ("zuora", "Zuora"), ("notion", "Notion"), ("slack", "Slack"),
]
SPF_FLATTENERS = [
    ("autospf", "AutoSPF"), ("ondmarc", "Red Sift OnDMARC"), ("vali.email", "Valimail"),
    ("powerspf", "PowerDMARC"), ("dmarcly", "DMARCLY"), ("easyspf", "EasyDMARC"),
    ("spf.has.pphosted", "Proofpoint hosted SPF"), ("spfwizard", "SPF flattener"), ("safespf", "SafeSPF"),
    ("_spf.smart.", "Red Sift OnDMARC"), ("mailhardener", "Mailhardener"),
]
TXT_VERIFY = [  # (prefix or substring, tool, what it suggests)
    ("google-site-verification", "Google (Search Console / Workspace)", ""),
    ("google-gws-recovery", "Google Workspace", ""),
    ("ms=", "Microsoft 365 tenant", ""),
    ("ms-domain-verification", "Microsoft (Entra / Azure app)", ""),
    ("facebook-domain-verification", "Meta Business", "runs or ran Meta ads"),
    ("atlassian-domain-verification", "Atlassian", "Jira / Confluence org"),
    ("atlassian-sending-domain-verification", "Atlassian", "Jira sends as their domain"),
    ("docusign=", "DocuSign", "signs contracts in DocuSign"),
    ("openai-domain-verification", "OpenAI", "ChatGPT workspace or API org"),
    ("anthropic-domain-verification", "Anthropic", "Claude workspace"),
    ("apple-domain-verification", "Apple", "Apple Business / Apple Pay"),
    ("stripe-verification", "Stripe", ""),
    ("zoom-domain-verification", "Zoom", ""), ("zoom_verify", "Zoom", ""),
    ("slack-domain-verification", "Slack", "Enterprise Grid / domain claim"),
    ("notion-domain-verification", "Notion", ""),
    ("hubspot-developer-verification", "HubSpot", "builds on HubSpot"),
    ("adobe-idp-site-verification", "Adobe", "Adobe enterprise"), ("adobe-sign-verification", "Adobe Sign", ""),
    ("onetrust-domain-verification", "OneTrust", ""),
    ("dropbox-domain-verification", "Dropbox", ""), ("box-domain-verification", "Box", ""),
    ("miro-verification", "Miro", ""), ("canva-site-verification", "Canva", ""),
    ("linear-domain-verification", "Linear", ""), ("airtable-verification", "Airtable", ""),
    ("pinterest-site-verification", "Pinterest", ""), ("yandex-verification", "Yandex", ""),
    ("zoho-verification", "Zoho", ""), ("klaviyo-site-verification", "Klaviyo", ""),
    ("mongodb-site-verification", "MongoDB Atlas", ""), ("postman-domain-verification", "Postman", ""),
    ("docker-verification", "Docker", ""), ("hcp-domain-verification", "HashiCorp Cloud", ""),
    ("teamviewer-sso-verification", "TeamViewer", ""), ("webexdomainverification", "Webex", ""),
    ("cisco-ci-domain-verification", "Cisco Webex", ""), ("twilio-domain-verification", "Twilio", ""),
    ("mixpanel-domain-verify", "Mixpanel", ""), ("loom-site-verification", "Loom", ""),
    ("loom-verification", "Loom", ""), ("calendly-site-verification", "Calendly", ""),
    ("wrike-verification", "Wrike", ""), ("segment-site-verification", "Segment", ""),
    ("knowbe4-site-verification", "KnowBe4", "security awareness training"),
    ("1password-site-verification", "1Password", ""), ("jamf-site-verification", "Jamf", "manages Macs"),
    ("status-page-domain-verification", "Statuspage", ""), ("have-i-been-pwned-verification", "HIBP", "security team monitors breaches"),
    ("tiktok-developers-site-verification", "TikTok", ""), ("shopify-verification-code", "Shopify", ""),
    ("ahrefs-site-verification", "Ahrefs", "does SEO"), ("globalsign-domain-verification", "GlobalSign", ""),
    ("brevo-code", "Brevo", ""), ("sendinblue-code", "Brevo", ""), ("mailru-verification", "Mail.ru", ""),
    ("amazonses:", "Amazon SES", ""), ("cursor-domain-verification", "Cursor", "engineering uses Cursor"),
    ("github-", "GitHub", ""), ("gitlab-", "GitLab", ""), ("vercel", "Vercel", ""),
    ("figma", "Figma", ""), ("asana", "Asana", ""), ("clickup", "ClickUp", ""), ("monday", "monday.com", ""),
    ("okta", "Okta", ""), ("duo_sso_verification", "Duo", ""), ("workplace-domain-verification", "Workplace (Meta)", ""),
    ("smartsheet", "Smartsheet", ""), ("citrix", "Citrix", ""), ("fastly-domain-delegation", "Fastly", ""),
    ("sophos-domain-verification", "Sophos", ""), ("drift-domain-verification", "Drift", ""),
    ("intercom", "Intercom", ""), ("freshworks", "Freshworks", ""), ("zapier-domain-verification", "Zapier", ""),
    ("perplexity", "Perplexity", ""), ("elevenlabs", "ElevenLabs", ""), ("twilio", "Twilio", ""),
    ("paddle-verification", "Paddle", ""), ("uber-domain-verification", "Uber for Business", ""),
    ("lucid", "Lucid", ""), ("webflow", "Webflow", ""), ("wiz-domain-verification", "Wiz", ""),
    ("neat-pulse-domain-verification", "Neat", ""), ("krisp-domain-verification", "Krisp", ""),
    ("rippling-domain-verification", "Rippling", ""), ("deel-domain-verification", "Deel", ""),
    ("whimsical", "Whimsical", ""), ("grammarly", "Grammarly", ""), ("jetbrains-domain-verification", "JetBrains", ""),
    ("docker", "Docker", ""), ("cloudflare-verify", "Cloudflare", ""), ("ca3-", "Cloudflare", ""),
    ("sentry", "Sentry", ""), ("datadog", "Datadog", ""), ("pagerduty", "PagerDuty", ""),
    ("heroku-domain-verification", "Heroku", ""), ("netlify", "Netlify", ""),
    ("google-play", "Google Play", ""), ("te-verification", "ThousandEyes", ""),
    ("proxy-ssl.webflow", "Webflow", ""), ("hubspot", "HubSpot", ""), ("salesforce", "Salesforce", ""),
    ("pardot", "Pardot", ""), ("mailchimp", "Mailchimp", ""), ("sendgrid", "SendGrid", ""),
    ("zendesk", "Zendesk", ""), ("wix", "Wix", ""), ("squarespace", "Squarespace", ""),
]
NS = [
    ("cloudflare", "Cloudflare DNS"), ("awsdns", "AWS Route 53"), ("domaincontrol", "GoDaddy DNS"),
    ("googledomains", "Google Domains"), ("google.com", "Google Cloud DNS"), ("azure-dns", "Azure DNS"),
    ("nsone", "NS1"), ("dnsimple", "DNSimple"), ("registrar-servers", "Namecheap DNS"),
    ("digitalocean", "DigitalOcean DNS"), ("vercel-dns", "Vercel DNS"), ("squarespace", "Squarespace DNS"),
    ("wixdns", "Wix DNS"), ("dns-parking", "Hostinger DNS"), ("hostinger", "Hostinger DNS"),
    ("ultradns", "UltraDNS"), ("akam.net", "Akamai DNS"), ("dnsmadeeasy", "DNS Made Easy"),
    ("netlify", "Netlify DNS"), ("nsone.net", "NS1"), ("bigrock", "BigRock DNS"), ("name.com", "Name.com DNS"),
    ("porkbun", "Porkbun DNS"), ("gandi", "Gandi DNS"), ("linode", "Linode DNS"), ("hetzner", "Hetzner DNS"),
    ("bluehost", "Bluehost DNS"), ("hostgator", "HostGator DNS"), ("zoho", "Zoho DNS"), ("dynect", "Oracle Dyn"),
    ("webflow", "Webflow DNS"), ("shopify", "Shopify DNS"), ("framer", "Framer DNS"),
]
CNAME = [
    ("vercel", "Vercel"), ("netlify", "Netlify"), ("webflow", "Webflow"), ("framer", "Framer"),
    ("wixdns", "Wix"), ("wix.com", "Wix"), ("squarespace", "Squarespace"), ("myshopify", "Shopify"),
    ("salesmate", "Salesmate"), ("pipedrive", "Pipedrive"), ("leadsquared", "LeadSquared"),
    ("shopify", "Shopify"), ("hubspot", "HubSpot"), ("hs-sites", "HubSpot CMS"), ("hubspotemail", "HubSpot"),
    ("hscoscdn", "HubSpot CMS"), ("zendesk", "Zendesk"), ("intercom", "Intercom"), ("freshdesk", "Freshdesk"),
    ("freshservice", "Freshservice"), ("freshworks", "Freshworks"), ("myfreshworks", "Freshworks"),
    ("helpscoutdocs", "Help Scout Docs"), ("helpscout", "Help Scout"), ("stspg-customer", "Statuspage"),
    ("betteruptime", "Better Stack"), ("betterstack", "Better Stack"), ("statuspage", "Statuspage"),
    ("instatus", "Instatus"), ("statuscast", "StatusCast"), ("status.io", "Status.io"), ("hund.io", "Hund"),
    ("openstatus", "OpenStatus"), ("uptimerobot", "UptimeRobot"), ("checklyhq", "Checkly"),
    ("incident.io", "incident.io"), ("gitbook", "GitBook"), ("mintlify", "Mintlify"),
    ("readme.io", "ReadMe"), ("readmessl", "ReadMe"), ("docusaurus", "Docusaurus"), ("document360", "Document360"),
    ("archbee", "Archbee"), ("fern", "Fern docs"), ("redocly", "Redocly"), ("stoplight", "Stoplight"),
    ("ghost.io", "Ghost"), ("wpengine", "WP Engine"), ("wpenginepowered", "WP Engine"), ("kinsta", "Kinsta"),
    ("wordpress", "WordPress.com"), ("wpcomstaging", "WordPress.com"), ("pantheonsite", "Pantheon"),
    ("medium.com", "Medium"), ("substack", "Substack"), ("beehiiv", "beehiiv"), ("hashnode", "Hashnode"),
    ("greenhouse", "Greenhouse"), ("lever.co", "Lever"), ("ashbyhq", "Ashby"), ("keka", "Keka"),
    ("darwinbox", "Darwinbox"), ("freshteam", "Freshteam"), ("workable", "Workable"), ("zohorecruit", "Zoho Recruit"),
    ("recruitee", "Recruitee"), ("teamtailor", "Teamtailor"), ("bamboohr", "BambooHR"), ("smartrecruiters", "SmartRecruiters"),
    ("workday", "Workday"), ("wellfound", "Wellfound"), ("springrecruit", "SpringRecruit"), ("skillate", "Skillate"),
    ("lemlist", "lemlist"), ("itrackly", "Instantly"), ("smartlead", "Smartlead"), ("apollo", "Apollo.io"),
    ("outreach", "Outreach"), ("salesloft", "Salesloft"), ("mailshake", "Mailshake"), ("woodpecker", "Woodpecker"),
    ("sendgrid", "SendGrid"), ("mailgun", "Mailgun"), ("mcsv", "Mailchimp"), ("list-manage", "Mailchimp"),
    ("mandrill", "Mandrill"), ("mkto", "Marketo"), ("marketo", "Marketo"), ("pardot", "Pardot"),
    ("exacttarget", "Salesforce Marketing Cloud"), ("unbouncepages", "Unbounce"), ("instapage", "Instapage"),
    ("leadpages", "Leadpages"), ("clickfunnels", "ClickFunnels"), ("customer.io", "Customer.io"),
    ("customeriomail", "Customer.io"), ("klaviyo", "Klaviyo"), ("activehosted", "ActiveCampaign"),
    ("sendinblue", "Brevo"), ("brevo", "Brevo"), ("mtasv", "Postmark"), ("postmarkapp", "Postmark"),
    ("sparkpost", "SparkPost"), ("amazonses", "Amazon SES"), ("mailjet", "Mailjet"), ("resend", "Resend"),
    ("loops.so", "Loops"), ("moengage", "MoEngage"), ("clevertap", "CleverTap"), ("webengage", "WebEngage"),
    ("netcore", "Netcore"), ("pepipost", "Netcore/Pepipost"), ("mailmodo", "Mailmodo"), ("iterable", "Iterable"),
    ("braze", "Braze"), ("onesignal", "OneSignal"), ("branch.io", "Branch"), ("bnc.lt", "Branch"),
    ("app.link", "Branch"), ("appsflyer", "AppsFlyer"), ("onelink", "AppsFlyer"), ("adjust", "Adjust"),
    ("rebrandly", "Rebrandly"), ("bitly", "Bitly"), ("bit.ly", "Bitly"), ("short.io", "Short.io"), ("dub.co", "Dub"),
    ("canny", "Canny"), ("featurebase", "Featurebase"), ("productboard", "Productboard"), ("frill", "Frill"),
    ("launchnotes", "LaunchNotes"), ("headwayapp", "Headway"), ("beamer", "Beamer"), ("changelogfy", "Changelogfy"),
    ("notion", "Notion"), ("super.so", "Super (Notion sites)"), ("vanta", "Vanta"), ("safebase", "SafeBase"),
    ("drata", "Drata"), ("sprinto", "Sprinto"), ("scrut", "Scrut"), ("trustarc", "TrustArc"), ("conveyor", "Conveyor"),
    ("oneleet", "Oneleet"), ("delve", "Delve"), ("secureframe", "Secureframe"),
    ("circle.so", "Circle"), ("discourse", "Discourse"), ("bettermode", "Bettermode"), ("tribe.so", "Bettermode"),
    ("mightynetworks", "Mighty Networks"), ("skool", "Skool"), ("commonroom", "Common Room"),
    ("thinkific", "Thinkific"), ("teachable", "Teachable"), ("kajabi", "Kajabi"), ("learnworlds", "LearnWorlds"),
    ("skilljar", "Skilljar"), ("trainn", "Trainn"), ("graphy", "Graphy"), ("workramp", "WorkRamp"),
    ("calendly", "Calendly"), ("typeform", "Typeform"), ("tally", "Tally"), ("jotform", "Jotform"),
    ("clerk", "Clerk auth"), ("auth0", "Auth0"), ("okta", "Okta"), ("workos", "WorkOS"), ("stytch", "Stytch"),
    ("descope", "Descope"), ("frontegg", "Frontegg"), ("kinde", "Kinde"), ("supertokens", "SuperTokens"),
    ("cognito", "AWS Cognito"), ("firebaseapp", "Firebase"), ("web.app", "Firebase Hosting"),
    ("supabase", "Supabase"), ("stripe", "Stripe"), ("chargebee", "Chargebee"), ("paddle", "Paddle"),
    ("recurly", "Recurly"), ("razorpay", "Razorpay"), ("zohohost", "Zoho"), ("zoho", "Zoho"),
    ("force.com", "Salesforce"), ("site.com", "Salesforce Experience Cloud"), ("salesforce", "Salesforce"),
    ("cloudfront", "AWS CloudFront"), ("elb.amazonaws", "AWS load balancer"), ("elasticbeanstalk", "AWS Elastic Beanstalk"),
    ("awsglobalaccelerator", "AWS Global Accelerator"), ("amplifyapp", "AWS Amplify"), ("awsapprunner", "AWS App Runner"),
    ("s3-website", "AWS S3 site"), ("execute-api", "AWS API Gateway"), ("amazonaws", "AWS"),
    ("azurewebsites", "Azure App Service"), ("azureedge", "Azure CDN"), ("azurefd", "Azure Front Door"),
    ("trafficmanager", "Azure Traffic Manager"), ("cloudapp.azure", "Azure"), ("azurestaticapps", "Azure Static Web Apps"),
    ("azurecontainerapps", "Azure Container Apps"), ("windows.net", "Azure"),
    ("googlehosted", "Google hosted"), ("run.app", "Google Cloud Run"), ("appspot", "Google App Engine"),
    ("googleusercontent", "Google Cloud"), ("herokuapp", "Heroku"), ("herokudns", "Heroku"), ("fly.dev", "Fly.io"),
    ("onrender", "Render"), ("railway", "Railway"), ("pages.dev", "Cloudflare Pages"), ("workers.dev", "Cloudflare Workers"),
    ("cdn.cloudflare", "Cloudflare"), ("github.io", "GitHub Pages"), ("gitlab.io", "GitLab Pages"),
    ("fastly", "Fastly"), ("edgekey", "Akamai"), ("edgesuite", "Akamai"), ("akamai", "Akamai"),
    ("b-cdn", "Bunny CDN"), ("kxcdn", "KeyCDN"), ("digitaloceanspaces", "DigitalOcean Spaces"),
    ("ondigitalocean", "DigitalOcean App Platform"), ("replit", "Replit"), ("lovable", "Lovable"),
    ("bubbleapps", "Bubble"), ("bubble.io", "Bubble"), ("softr", "Softr"), ("glideapp", "Glide"),
    ("retool", "Retool"), ("streamlit", "Streamlit"), ("huggingface", "Hugging Face"), ("modal.run", "Modal"),
    ("ngrok", "ngrok"), ("livekit", "LiveKit"), ("twilio", "Twilio"), ("plivo", "Plivo"), ("exotel", "Exotel"),
    ("daily.co", "Daily"), ("agora", "Agora"), ("posthog", "PostHog"), ("segment", "Segment"),
    ("rudderstack", "RudderStack"), ("mixpanel", "Mixpanel"), ("amplitude", "Amplitude"), ("heap", "Heap"),
    ("metabase", "Metabase"), ("grafana", "Grafana Cloud"), ("sentry", "Sentry"), ("datadog", "Datadog"),
    ("newrelic", "New Relic"), ("atlassian", "Atlassian"), ("jira", "Jira"), ("zohodesk", "Zoho Desk"),
    ("kustomer", "Kustomer"), ("gorgias", "Gorgias"), ("crisp", "Crisp"), ("tawk", "Tawk"), ("pylon", "Pylon"),
    ("plain.com", "Plain"), ("front", "Front"), ("gleap", "Gleap"), ("userpilot", "Userpilot"),
    ("storylane", "Storylane"), ("navattic", "Navattic"), ("arcade", "Arcade"), ("supademo", "Supademo"),
    ("wistia", "Wistia"), ("vimeo", "Vimeo"), ("livestorm", "Livestorm"), ("luma", "Luma"), ("zoom", "Zoom"),
    ("goldcast", "Goldcast"), ("airmeet", "Airmeet"), ("hopin", "Hopin"), ("partnerstack", "PartnerStack"),
    ("rewardful", "Rewardful"), ("firstpromoter", "FirstPromoter"), ("tolt", "Tolt"),
    ("carrd", "Carrd"), ("godaddysites", "GoDaddy Website Builder"), ("hostinger", "Hostinger"),
    ("sprinklr", "Sprinklr"), ("contentful", "Contentful"), ("sanity", "Sanity"), ("strapi", "Strapi"),
    ("readthedocs", "Read the Docs"), ("swaggerhub", "SwaggerHub"), ("postman", "Postman"), ("bump.sh", "Bump.sh"),
    ("scalar", "Scalar"), ("zuplo", "Zuplo"), ("kong", "Kong"), ("apigee", "Apigee"),
]
A_HOSTS = [
    ("76.76.21.", "Vercel"), ("216.198.79.", "Vercel"), ("216.150.1.", "Vercel"), ("216.150.16.", "Vercel"), ("64.29.17.", "Vercel"), ("75.2.60.5", "Netlify"),
    ("75.2.70.75", "Webflow"), ("99.83.190.102", "Webflow"), ("198.185.159.", "Squarespace"),
    ("198.49.23.", "Squarespace"), ("185.230.63.", "Wix"), ("23.227.38.", "Shopify"), ("199.60.103.", "HubSpot CMS"),
    ("185.199.108.", "GitHub Pages"), ("185.199.109.", "GitHub Pages"), ("185.199.110.", "GitHub Pages"),
    ("185.199.111.", "GitHub Pages"), ("104.16.", "Cloudflare proxy"), ("104.17.", "Cloudflare proxy"),
    ("104.18.", "Cloudflare proxy"), ("104.19.", "Cloudflare proxy"), ("104.20.", "Cloudflare proxy"),
    ("104.21.", "Cloudflare proxy"), ("104.22.", "Cloudflare proxy"), ("104.26.", "Cloudflare proxy"),
    ("172.64.", "Cloudflare proxy"), ("172.66.", "Cloudflare proxy"), ("172.67.", "Cloudflare proxy"),
    ("188.114.", "Cloudflare proxy"), ("31.43.160.", "Framer"), ("31.43.161.", "Framer"),
]
DMARC_RUA = [
    ("brevo", "Brevo"),
    ("dmarcian", "dmarcian"), ("easydmarc", "EasyDMARC"), ("vali.email", "Valimail"),
    ("postmarkapp", "Postmark DMARC"), ("ondmarc", "Red Sift OnDMARC"), ("redsift", "Red Sift OnDMARC"),
    ("powerdmarc", "PowerDMARC"), ("cloudflare", "Cloudflare DMARC Management"), ("agari", "Agari"),
    ("proofpoint", "Proofpoint EFD"), ("dmarcly", "DMARCLY"), ("uriports", "URIports"),
    ("mxtoolbox", "MxToolbox"), ("dmarcanalyzer", "DMARC Analyzer (Mimecast)"), ("mimecast", "Mimecast DMARC"),
    ("emailguard", "EmailGuard"), ("glockapps", "GlockApps"), ("sendmarc", "Sendmarc"),
    ("dmarc-report", "DMARC Report"), ("progist", "ProDMARC"), ("inbox.suped", "Suped"), ("zapmail", "Zapmail"),
    ("mailhardener", "Mailhardener"), ("report-uri", "Report URI"), ("fraudmarc", "Fraudmarc"),
    ("dmarcadvisor", "DMARC Advisor"), ("kdmarc", "KDMARC"), ("google.com", "Google Postmaster"),
]
SUBS = ("www app docs help support status blog careers jobs go info email em click links link track "
        "trail inst mail news learn community api cdn shop pay trust security feedback changelog "
        "academy events pages lp get try console dashboard portal login auth accounts id sso "
        "developer developers dev staging demo book meet partners updates roadmap kb faq "
        "billing checkout analytics metrics data admin studio platform cloud my").split()
DKIM = {  # selector -> vendor guess when the selector alone is telling
    "google": "Google Workspace", "selector1": "Microsoft 365", "selector2": "Microsoft 365",
    "k1": "Mailchimp", "k2": "Mailchimp", "k3": "Mailchimp", "mandrill": "Mandrill",
    "s1": "SendGrid", "s2": "SendGrid", "smtpapi": "SendGrid", "krs": "Mailgun", "mailo": "Mailgun",
    "pic": "Mailgun", "mx": "Mailgun", "smtp": "Mailgun", "zoho": "Zoho Mail", "zmail": "Zoho Mail",
    "fm1": "Fastmail", "fm2": "Fastmail", "fm3": "Fastmail", "protonmail": "Proton Mail",
    "sig1": "iCloud Mail", "cm": "Campaign Monitor", "kl": "Klaviyo", "kl2": "Klaviyo",
    "resend": "Resend", "intercom": "Intercom", "zendesk1": "Zendesk", "zendesk2": "Zendesk",
    "fd": "Freshdesk", "fd2": "Freshdesk", "fwdkim1": "Freshworks", "m1": "Marketo",
    "scph0123": "SparkPost", "ctct1": "Constant Contact", "ctct2": "Constant Contact",
    "mail": "", "default": "", "dkim": "", "brevo1": "Brevo", "brevo2": "Brevo", "mailjet": "Mailjet",
    "pm": "Postmark", "cio": "Customer.io", "hs1": "HubSpot", "hs2": "HubSpot", "sfdc": "Salesforce",
    "mte1": "Mailtrap", "mte2": "Mailtrap", "ml": "MailerLite", "mlsend2": "MailerLite",
    "lo": "Loops", "bh": "beehiiv", "ac": "ActiveCampaign", "dk": "", "key1": "", "s": "", "x": "",
    "titan1": "Titan Mail", "hse1": "Hostinger Mail", "everlytickey1": "Everlytic", "turbo-smtp": "turboSMTP",
    "zcp": "Zoho Campaigns", "zc": "Zoho Campaigns", "smtp2go": "SMTP2GO", "s1024": "", "selector": "",
    "amazonses": "Amazon SES", "msg91": "MSG91", "nc2048": "Netcore", "pp": "Proofpoint", "mimecast": "Mimecast",
}


def dig(name, rtype):
    """Return [(type, value)] from the answer section; [] if no records or no reply."""
    for r in RESOLVERS:
        try:
            p = subprocess.run(["dig", "+noall", "+answer", "+time=3", "+tries=1", f"@{r}", name, rtype],
                               capture_output=True, text=True, timeout=12)
        except subprocess.TimeoutExpired:
            continue
        if p.returncode != 0:
            continue
        out = []
        for line in p.stdout.splitlines():
            if not line or line.startswith(";"):
                continue
            parts = line.split(None, 4)
            if len(parts) < 5:
                continue
            t, v = parts[3], parts[4].strip()
            if t == "TXT":
                v = "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', v))
            else:
                v = v.rstrip(".")
            out.append((t, v))
        return out
    return []


def match(table, s):
    s = s.lower()
    for row in table:
        if row[0] in s:
            return row
    return None


def norm(d):
    d = d.strip().lower()
    d = re.sub(r"^[a-z]+://", "", d)
    d = d.split("/")[0].split("?")[0]
    if "@" in d:
        d = d.split("@")[1]
    return re.sub(r"^www\.", "", d)


def scan(domain, deep=True, pool=None):
    f = []  # findings: {category, tool, evidence, note}
    raw = {}

    def add(cat, tool, ev, note=""):
        if not any(x["category"] == cat and x["tool"] == tool for x in f):
            f.append({"category": cat, "tool": tool, "evidence": ev, "note": note})

    base = {(q, t): pool.submit(dig, q, t) for q, t in
            [(domain, "MX"), (domain, "TXT"), ("_dmarc." + domain, "TXT"), (domain, "NS"), (domain, "A")]}
    mx = sorted(v.split()[-1].lower() for t, v in base[(domain, "MX")].result() if t == "MX")
    txt = [v for t, v in base[(domain, "TXT")].result() if t == "TXT"]
    dmarc = [v for t, v in base[("_dmarc." + domain, "TXT")].result() if t == "TXT" and "dmarc" in v.lower()]
    ns = sorted(v.lower() for t, v in base[(domain, "NS")].result() if t == "NS")
    apex_a = [v for t, v in base[(domain, "A")].result() if t == "A"]
    raw.update(mx=mx, txt=txt, dmarc=dmarc, ns=ns, a=apex_a)
    issues, notes = [], []

    # MX
    if not mx:
        issues.append("no MX record: domain does not receive email")
    for h in mx:
        g, i = match(MX_GATEWAY, h), match(MX_INBOX, h)
        if g:
            add("email security gateway", g[1], f"MX {h}", "a filter reads mail before the inbox")
        elif i:
            add("inbox", i[1], f"MX {h}")
        else:
            add("inbox", "unrecognised / self-hosted", f"MX {h}")

    # SPF
    spfs = [t for t in txt if t.lower().startswith("v=spf1")]
    if len(spfs) > 1:
        issues.append(f"{len(spfs)} SPF records (must be exactly one; SPF fails with permerror)")
    if mx and not spfs:
        issues.append("no SPF record")
    unmapped_spf = []
    for spf in spfs:
        toks = spf.split()
        incs = [t.split(":", 1)[1] for t in toks if t.lower().startswith(("include:", "+include:"))]
        incs += [t.split("=", 1)[1] for t in toks if t.lower().startswith("redirect=")]
        for inc in incs:
            fl, m = match(SPF_FLATTENERS, inc), match(SPF, inc)
            if fl:
                add("spf management", fl[1], f"SPF include:{inc}", "flattened SPF hides the real sender list")
            elif m:
                add("sends email as the domain", m[1], f"SPF include:{inc}")
            else:
                unmapped_spf.append(inc)
        if len(incs) > 10:
            issues.append(f"SPF has {len(incs)} includes (10-lookup limit likely exceeded)")
        if toks and toks[-1].lower() in ("+all", "all"):
            issues.append("SPF ends in +all (anyone may send as this domain)")
        elif not any(t.lower().endswith("all") for t in toks) and not any("redirect=" in t.lower() for t in toks):
            issues.append("SPF has no 'all' mechanism")

    # TXT verifications
    unmapped_txt = []
    for t in txt:
        if t.lower().startswith("v=spf1"):
            continue
        key = re.split(r"[=:]", t, maxsplit=1)[0].lower()
        m = next((r for r in TXT_VERIFY if (key + "=" == r[0] if r[0] == "ms=" else r[0].rstrip("=:") in key)), None)
        short = t if len(t) <= 70 else t[:67] + "..."
        if m:
            add("verified domain with", m[1], f"TXT {short}", m[2])
        else:
            unmapped_txt.append(short)

    # DMARC
    if not dmarc:
        issues.append("no DMARC record")
    if len(dmarc) > 1:
        issues.append(f"{len(dmarc)} DMARC records (receivers ignore DMARC entirely)")
    pol = ""
    for d in dmarc:
        mm = re.search(r"\bp\s*=\s*(\w+)", d, re.I)
        pol = mm.group(1).lower() if mm else pol
        for addr in re.findall(r"mailto:([^,;\s]+)", d):
            dom = addr.split("@")[-1].lower()
            m = match(DMARC_RUA, dom)
            if m:
                add("dmarc reporting", m[1], f"DMARC rua/ruf {addr}")
            elif not dom.endswith(domain):
                add("dmarc reporting", f"reports go to {dom}", f"DMARC rua/ruf {addr}",
                    "external mailbox: an agency or a second company domain")
        if re.search(r"ru[af]\s*=\s*mailto:\s*(;|$)", d, re.I):
            issues.append("DMARC has an empty rua/ruf mailto:")
    if pol == "none":
        issues.append("DMARC p=none (monitoring only, spoofing not blocked)")

    # NS
    for h in ns:
        m = match(NS, h)
        if m:
            add("dns host", m[1], f"NS {h}")
    for ip in apex_a:
        m = match(A_HOSTS, ip)
        if m and ip.startswith(m[0]):
            add("website host", m[1], f"A {domain} -> {ip}")

    live = []
    if deep:
        wc = [r for lbl in ("zz-probe-x7q9k2", "qq-none-4h8d1", "xv-absent-9m3t7")
              for r in dig(f"{lbl}.{domain}", "A")]
        pfx = lambda ip: ".".join(ip.split(".")[:2])
        wc_sig = {pfx(v) if t == "A" else v for t, v in wc}
        subs = {s: pool.submit(dig, f"{s}.{domain}", "A") for s in SUBS}
        dk = {s: pool.submit(dig, f"{s}._domainkey.{domain}", "TXT") for s in DKIM}
        for s, fut in subs.items():
            recs = fut.result()
            if not recs or (wc_sig and {pfx(v) if t == "A" else v for t, v in recs} <= wc_sig):
                continue
            cn = [v for t, v in recs if t == "CNAME"]
            ips = [v for t, v in recs if t == "A"]
            host = f"{s}.{domain}"
            m = None
            for c in cn:
                m = match(CNAME, c)
                if m:
                    add(f"subdomain: {s}.", m[1], f"CNAME {host} -> {c}")
                    break
            if not m:
                for ip in ips:
                    a = match(A_HOSTS, ip)
                    if a and ip.startswith(a[0]):
                        m = a
                        add(f"subdomain: {s}.", a[1], f"A {host} -> {ip}")
                        break
            live.append({"host": host, "cname": cn, "a": ips, "tool": m[1] if m else ""})
        for s, fut in dk.items():
            recs = fut.result()
            if not recs:
                continue
            cn = [v for t, v in recs if t == "CNAME"]
            has_key = any(t == "TXT" and ("p=" in v or "dkim" in v.lower()) for t, v in recs)
            if not cn and not has_key:
                continue
            vendor = ""
            for c in cn:
                m = match(CNAME, c) or match(SPF, c)
                if m:
                    vendor = m[1]
                    break
            vendor = vendor or DKIM[s]
            ev = f"DKIM {s}._domainkey" + (f" -> {cn[0]}" if cn else " (key published)")
            add("signs email with (DKIM)", vendor or f"unknown sender (selector '{s}')", ev)
        if wc_sig:
            notes.append("wildcard DNS: every subdomain resolves, so only subdomains that differ from the wildcard are listed")

    tools = []
    for x in f:
        t = x["tool"]
        if t not in tools and not t.startswith(("unrecognised", "unknown", "reports go to")):
            tools.append(t)
    return {"domain": domain, "findings": f, "issues": issues, "notes": notes, "tools": tools, "dmarc_policy": pol,
            "unmapped_spf_includes": unmapped_spf, "unmapped_txt": unmapped_txt,
            "live_subdomains": live, "raw": raw, "deep": deep}


def report(r):
    L = [f"\n=== {r['domain']} ===  ({'deep' if r['deep'] else 'quick'} scan)"]
    if not r["raw"]["ns"] and not r["raw"]["mx"] and not r["raw"]["a"]:
        L.append("  No DNS records found: check the domain spelling.")
        return "\n".join(L)
    cats = {}
    for x in r["findings"]:
        cats.setdefault(x["category"], []).append(x)
    for cat, items in cats.items():
        L.append(f"\n{cat.upper()}")
        for x in items:
            L.append(f"  {x['tool']:<38} {x['evidence']}" + (f"   [{x['note']}]" if x["note"] else ""))
    if r["dmarc_policy"]:
        L.append(f"\nDMARC POLICY  p={r['dmarc_policy']}   {' | '.join(r['raw']['dmarc'])}")
    if r["issues"]:
        L.append("\nISSUES (candidate 'btw' lines; re-check before quoting)")
        L += [f"  - {i}" for i in r["issues"]]
    L += [f"\nNOTE  {n}" for n in r["notes"]]
    if r["unmapped_spf_includes"]:
        L.append("\nSPF INCLUDES NOT IN THE SIGNATURE TABLE (identify by hand)")
        L += [f"  {i}" for i in r["unmapped_spf_includes"]]
    if r["unmapped_txt"]:
        L.append("\nOTHER TXT RECORDS")
        L += [f"  {i}" for i in r["unmapped_txt"]]
    other = [s for s in r["live_subdomains"] if not s["tool"]]
    if other:
        L.append("\nLIVE SUBDOMAINS WITH NO KNOWN VENDOR")
        for s in other:
            L.append(f"  {s['host']:<34} {' -> '.join(s['cname']) or ', '.join(s['a'])}")
    if r.get("site"):
        L.append(webcheck.report(r["site"]))
    return "\n".join(L)


def row(r):
    def by(*cats):
        return "; ".join(dict.fromkeys(x["tool"] for x in r["findings"] if x["category"].startswith(cats)))
    out = {
        "dns_inbox": by("inbox"), "dns_security_gateway": by("email security"),
        "dns_sends_as": by("sends email"), "dns_verified_with": by("verified"),
        "dns_dkim": by("signs email"), "dns_subdomain_tools": by("subdomain"),
        "dns_host": by("dns host"), "dns_website_host": by("website host"),
        "dns_dmarc_policy": r["dmarc_policy"], "dns_dmarc_reporting": by("dmarc reporting"),
        "dns_issues": "; ".join(r["issues"]), "dns_unmapped_spf": "; ".join(r["unmapped_spf_includes"]),
        "dns_all_tools": "; ".join(r["tools"]),
    }
    if "site" in r:
        for kind in ("FORM", "SCRIPT"):
            hits = [x for x in r["site"]["findings"] if x["kind"] == kind]
            out[f"site_{kind.lower()}_tools"] = "; ".join(x["tool"] for x in hits)
            out[f"site_{kind.lower()}_evidence"] = "; ".join(f"{x['evidence']} on {x['page']}" for x in hits)
        out["site_notes"] = "; ".join(r["site"]["notes"])
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("domains", nargs="*")
    ap.add_argument("--csv"); ap.add_argument("--col", default="domain"); ap.add_argument("--out")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--deep", action="store_true"); ap.add_argument("--quick", action="store_true")
    ap.add_argument("--site", action="store_true"); ap.add_argument("--no-site", action="store_true")
    a = ap.parse_args()
    if not a.domains and not a.csv:
        ap.error("give domains or --csv")
    rows_in, doms = [], [norm(d) for d in a.domains]
    if a.csv:
        with open(a.csv, newline="", encoding="utf-8-sig") as fh:
            rows_in = list(csv.DictReader(fh))
        if rows_in and a.col not in rows_in[0]:
            ap.error(f"column '{a.col}' not in {list(rows_in[0])}")
        doms = [norm(r[a.col] or "") for r in rows_in]
    deep = a.deep or (not a.quick and not a.csv)
    site = not a.no_site and (a.site or not a.csv)
    uniq = [d for d in dict.fromkeys(doms) if d]
    res = {}
    with ThreadPoolExecutor(32) as pool, ThreadPoolExecutor(4 if deep else 12) as outer:
        for d, r in zip(uniq, outer.map(lambda d: scan(d, deep, pool), uniq)):
            res[d] = r
        if site:
            for d, w in zip(uniq, outer.map(webcheck.check, uniq)):
                res[d]["site"] = w
        for d, r in res.items():
            if a.csv:
                print(f"  {d}: {len(r['tools'])} tools", file=sys.stderr)
    if a.csv:
        out = a.out or re.sub(r"\.csv$", "", a.csv) + "-dns-stack.csv"
        extra = list(row(next(iter(res.values()))).keys()) if res else []
        with open(out, "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(rows_in[0].keys()) + extra)
            w.writeheader()
            for r_in, d in zip(rows_in, doms):
                w.writerow({**r_in, **(row(res[d]) if d in res else {})})
        print(f"wrote {out} ({len(rows_in)} rows, {len(uniq)} unique domains)")
        if a.json:
            print(json.dumps(list(res.values()), indent=1))
    elif a.json:
        print(json.dumps(list(res.values()), indent=1))
    else:
        for d in uniq:
            print(report(res[d]))


if __name__ == "__main__":
    main()
