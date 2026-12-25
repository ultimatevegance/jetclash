// Node 24: node tests/oracle.mjs /path/to/clash-verge-rev
// Loads the pinned upstream TS directly; only writes the adjacent synthetic corpus.
import { registerHooks } from 'node:module'
import { writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { execFileSync } from 'node:child_process'

const root = process.argv[2]
const revision = execFileSync('git', ['rev-parse', 'HEAD'], {cwd: root, encoding:'utf8'}).trim()
if (revision !== '85eb3931b9783ece4be2d6a4e0773c7807d61f2c') throw Error('unexpected upstream revision')
registerHooks({
  resolve(specifier, context, next) {
    return next(specifier.startsWith('./') ? specifier + '.ts' : specifier, context)
  },
})
const {default: parse} = await import(pathToFileURL(resolve(root,'src/utils/uri-parser/index.ts')))
const b64 = s => Buffer.from(s).toString('base64url')
const vm = opts => 'vmess://' + b64(JSON.stringify({add:'node.test',port:'443',id:'test',...opts}))
const inputs = [
  'HTTP://me:p%3Aa@node.test:8080?tls&skip_cert_verify=false&ip-version=no#Hello%20World',
  'https://node.test?fingerprint=abc&tls=1',
  'socks://[::1]:1080?udp&ip_version=ipv6',
  'socks5://demo@node.test?tls=0&udp=',
  'anytls://a:b@node.test?alpn=h2,%20h3,&hpkp=foo&fp=chrome&insecure&udp=0&idle_session_timeout=30s&min-idle-session=2',
  'hy://node.test?auth=test&upmbps=10&downmbps=35&peer=abc&insecure=1&obfsParam=test&fast_open&recv_window=23&disable_mtu_discovery',
  'hysteria://node.test:9000/?protocol=faketcp&mport=9000-9005&alpn=h3,h2&ca_str=test&fingerprint=abc',
  'hy2://pw%2B@node.test?obfs=none&peer=abc&fastopen&pinSHA256=foo',
  'hysteria2://pass@node.test?insecure=false&obfs=salamander&obfs_password=abc&mport=443-444&sni=test',
  'tuic://id:p%40ss@node.test?alpn=h3&reduce_rtt&heartbeat_interval=15&allow_insecure=1&udp_relay_mode=native&congestion_controller=bbr&max_open_streams=10',
  'wg://test%3D@node.test:51820?address=10.0.0.2/32,::1/128&publickey=x&reserved=3,1,2&allowed_ips=0.0.0.0/0,::/0&dns=1.1.1.1,8.8.8.8&mtu=1320&remote_dns_resolve',
  'wireguard://abc@node.test?ip=10.1.2.3&public-key=test&pre_shared_key=demo&udp=0',
  'trojan://p%3Aass@node.test?type=ws&host=s.test&path=%2Ffoo&fp=test&alpn=h2,http%2F1.1&skip-cert-verify&encryption=ss;aes;test#%E6%B5%8B%E8%AF%95',
  'trojan://demo@node.test:8443?type=grpc&path=hello&sni=test&client-fingerprint=safari',
  'ss://'+b64('aes-128-gcm:test@[::1]:82')+'#node',
  'ss://'+b64('chacha20-poly1305:a:b')+'@node.test:123/?plugin=obfs-local%3Bobfs%3Dtls%3Bobfs-host%3Ds.test&uot&tfo=1',
  'ss://aes-256-gcm:demo@node.test:123?plugin=v2ray-plugin;host=s.test;path=/x;tls',
  'ss://other:demo@node.test:123?v2ray-plugin='+b64('{"tls":true}'),
  'ssr://'+b64('[::1]:8080:origin:aes-128-cfb:plain:'+b64('pass')+'/?remarks='+b64(' demo ')+'&protoparam='+b64('a b')),
  'ssr://'+b64('node.test:8000:auth_sha1_v4:rc4-md5:tls1.2_ticket_auth:'+b64('pw')),
  'vless://id@node.test:443?security=reality&pbk=demo&sid=00&fp=firefox&flow=xtls-rprx-vision&encryption=none&allowInsecure=false',
  'vless://id@node.test:443?type=ws&security=tls&host=a.test&path=%2Fsocket&flow=not_valid&remarks=demo',
  'vless://id@node.test:443?type=websocket&obfsParam=%7B%22Host%22%3A%22abc%22%7D',
  'vless://id@node.test:443?type=grpc&path=svc&security=tls&peer=node.test',
  'vless://id@node.test:443?type=xhttp&path=/abc&mode=auto&host=host.test',
  'vless://id@node.test:443?type=h2&host=host.test&security=tls',
  'vless://id@node.test:443?headerType=http&path=/home&security=tls&host=test',
  'vless://'+b64('auto:id@node.test:443')+'?tls=1&pbk=key&type=sw&path=/path',
  vm({net:'ws',host:'test',tls:'tls',verify_cert:false,aid:3,ps:' Demo '}),
  vm({net:'http',host:['z','a'],path:['/3','/1'],aid:null,scy:null}),
  vm({net:'grpc',path:'service',tls:1,sni:'s.test',aid:'2x'}),
  vm({net:'h2',host:'{"Host":"test"}',tls:true}),
  vm({net:'httpupgrade',verify_cert:null}),
  vm({net:'ws',host:null,path:null}),
  'vmess://'+b64('auto:demo@node.test:443')+'?remarks=hello&tls=1&obfs=websocket&obfsParam=abc&path=/demo',
  'vmess://'+b64('Demo = vmess, node.test, 443, auto, "id", obfs=wss, obfs-header="Host: s.test", obfs-path="/ws", udp-relay=true, tls-verification=false'),
  'ss://no-server', 'ss://a:b@node.test:99999', 'ss://a:b@node.test:80?plugin=unknown',
  'vless://id@node.test', 'vless://id@node.test:0', 'vmess://broken',
  vm({port:'9007199254740993'}), 'trojan://node.test', 'tuic://abc@node.test', 'other://node.test'
]
console.warn = () => {}
const corpus = inputs.map(uri => {
  try { return [uri, parse(uri)] } catch { return [uri, null] }
})
writeFileSync(new URL('corpus.json',import.meta.url), JSON.stringify(corpus,null,2)+'\n')
console.log(`${corpus.length} cases, ${corpus.filter(x=>x[1]).length} accepted`)
