"""Private stock Keycloak email verification; signed links remain in memory only.

Ports must provide read-only provider_email_verified(), trigger_verify_email(),
mailbox_messages(recipient), and browser_request(method, url, fields). Browser
requests must disable automatic redirects and use the fixture CA and cookie jar.
No invocation starts a service or writes a provider verification claim.
"""
import html
from html.parser import HTMLParser
import re
import time
import threading
from urllib.parse import urlsplit, urljoin

ORIGIN='https://fixture.local:8443'
PREFIX='/sso/realms/armoney/login-actions/'

class Mailbox:
    """One immutable synthetic recipient, at most four messages, no disk/output."""
    def __init__(self,recipient):self.recipient=recipient;self._messages=[];self._lock=threading.Lock()
    def __repr__(self):return 'PrivateProviderEmailMailbox[redacted]'
    def accept(self,message):
        link=message_link(message,self.recipient)
        with self._lock:
            require(len(self._messages)<4 and all(message_link(old,self.recipient)!=link for old in self._messages))
            self._messages.append(message)
    def messages(self,recipient):
        require(recipient==self.recipient)
        with self._lock:return list(self._messages)

def require(value):
    if not value: raise RuntimeError('provider_email_witness_rejected') from None

def action_url(value):
    require(type(value) is str and len(value)<=16384 and not any(ord(c)<33 for c in value))
    parsed=urlsplit(value)
    require(parsed.scheme=='https' and parsed.netloc=='fixture.local:8443'
        and not parsed.fragment and parsed.path in (PREFIX+'action-token',PREFIX+'required-action')
        and parsed.query and '%' not in parsed.path)
    return value

class _Page(HTMLParser):
    def __init__(self): super().__init__(convert_charrefs=True);self.links=[];self.forms=[];self.current=None
    def handle_starttag(self,tag,attrs):
        attrs=dict(attrs)
        if tag=='a' and 'href' in attrs:self.links.append(attrs['href'])
        if tag=='form':
            require(self.current is None)
            self.current={'action':attrs.get('action',''),'method':attrs.get('method','get').lower(),'fields':{}}
            self.forms.append(self.current)
        if tag=='input' and self.current is not None and attrs.get('type','').lower()=='hidden':
            name=attrs.get('name');require(name and name not in self.current['fields'])
            self.current['fields'][name]=attrs.get('value','')
    def handle_endtag(self,tag):
        if tag=='form':self.current=None

def message_link(message,recipient):
    require(message.get_all('To')==[recipient] and not message.get_all('Cc') and not message.get_all('Bcc'))
    links=set()
    for part in message.walk():
        if part.get_content_type() not in ('text/plain','text/html'):continue
        body=part.get_content();require(type(body) is str and len(body)<=65536)
        if part.get_content_type()=='text/html':
            page=_Page();page.feed(body);candidates=page.links
        else:candidates=re.findall(r'https://[^\s<>"\']+',body)
        for candidate in candidates:
            candidate=html.unescape(candidate)
            if '/login-actions/' in candidate:links.add(action_url(candidate))
    require(len(links)==1)
    return links.pop()

def verify_provider_email(ports,recipient,deadline):
    require(type(recipient) is str and re.fullmatch(r'[a-z0-9._+\-]+@[a-z0-9.\-]+\.(test|invalid)',recipient))
    require(time.monotonic()<deadline and ports.provider_email_verified() is False)
    require(ports.mailbox_messages(recipient)==[])
    ports.trigger_verify_email()
    messages=[]
    while time.monotonic()<deadline:
        messages=ports.mailbox_messages(recipient)
        if messages:break
        time.sleep(min(.05,max(0,deadline-time.monotonic())))
    require(len(messages)==1)
    link=message_link(messages[0],recipient)
    seen={link};consumed=1
    url=link;method='GET';fields=None
    for _ in range(12):
        require(time.monotonic()<deadline)
        status,headers,body=ports.browser_request(method,action_url(url),fields)
        require(type(status) is int and len(body)<=131072)
        if status in (302,303):
            url=action_url(urljoin(url,headers.get('Location','')));method='GET';fields=None;continue
        require(status==200)
        page=_Page();page.feed(body.decode('utf-8'))
        if ports.provider_email_verified() is True:break
        messages=ports.mailbox_messages(recipient)
        require(consumed<=len(messages)<=4)
        if len(messages)>consumed:
            require(len(messages)==consumed+1)
            fresh=message_link(messages[consumed],recipient);require(fresh not in seen)
            seen.add(fresh);consumed+=1
            url=fresh;method='GET';fields=None;continue
        if page.forms:
            require(len(page.forms)==1)
            form=page.forms[0];require(form['method']=='post')
            url=action_url(urljoin(url,form['action']));method='POST';fields=form['fields']
        else:
            # Stock info.ftl exposes actionUri as a confirmation link.
            candidates=[action_url(urljoin(url,value)) for value in page.links
                if '/login-actions/' in urljoin(url,value)]
            require(len(candidates)==1)
            url=candidates[0];method='GET';fields=None
    require(ports.provider_email_verified() is True and time.monotonic()<deadline)
    # Read-only state remains verified; replay must not re-enter a confirmation form.
    for used in seen:
        require(time.monotonic()<deadline)
        status,headers,body=ports.browser_request('GET',used,None)
        require(status in (200,400) and len(body)<=131072)
        page=_Page();page.feed(body.decode('utf-8'))
        require(not page.forms and not any('/login-actions/' in value for value in page.links))
    require(ports.provider_email_verified() is True)
    return {'state':'stock_provider_email_verified'}
