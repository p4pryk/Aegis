import http.server
import json
import os
import pathlib
import shutil
import ssl
import subprocess
import tempfile
import threading
import unittest
import urllib.error
from unittest.mock import patch

import ai_worker


class ModelTransport(unittest.TestCase):
    def row(self):
        return {'id':'fixture','kind':'fixture','version':1,
                'evidence_json':json.dumps({'events':[],'allowed_actions':[]})}

    def test_invalid_endpoint_fails_before_managed_identity_token_is_requested(self):
        endpoints=('http://example.invalid','https://user:pass@example.invalid',
                   'https://example.invalid/?token=value','https://example.invalid/#fragment',
                   'https://example.invalid:bad','https://example.invalid\n.attacker.invalid')
        for endpoint in endpoints:
            with self.subTest(endpoint=endpoint),patch.object(ai_worker,'token') as token,patch.object(ai_worker,'open_model') as send:
                with self.assertRaises(ValueError):ai_worker.analyze(self.row(),{'endpoint':endpoint,'deployment':'test'})
                token.assert_not_called();send.assert_not_called()

    def test_exact_configured_host_scope_is_checked_before_token(self):
        config={'endpoint':'https://example.invalid','deployment':'test','allowed_hosts':['other.invalid']}
        with patch.object(ai_worker,'token') as token,self.assertRaises(ValueError):ai_worker.analyze(self.row(),config)
        token.assert_not_called()
        self.assertEqual(ai_worker.model_endpoint(dict(config,allowed_hosts=['EXAMPLE.INVALID'])),'https://example.invalid')
        for hosts in ([],['*.invalid'],['example.invalid',''],['example.invalid']*9,'example.invalid'):
            with self.subTest(hosts=hosts),self.assertRaises(ValueError):ai_worker.model_endpoint(dict(config,allowed_hosts=hosts))

    @unittest.skipUnless(shutil.which('openssl'),'OpenSSL is required for local TLS test')
    def test_real_tls_request_succeeds_and_cross_host_redirect_never_receives_token(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);key=root/'key.pem';cert=root/'cert.pem'
            subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(key),
                            '-out',str(cert),'-days','1','-subj','/CN=localhost',
                            '-addext','subjectAltName=DNS:localhost'],capture_output=True,check=True,timeout=30)
            seen={'origin':[],'destination':[]};mode={'redirect':False};destination=None
            class Destination(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    seen['destination'].append(self.headers.get('Authorization'));self.send_response(200);self.end_headers()
                def log_message(self,*args):pass
            class Origin(http.server.BaseHTTPRequestHandler):
                def do_POST(self):
                    seen['origin'].append(self.headers.get('Authorization'))
                    self.rfile.read(int(self.headers.get('Content-Length','0')))
                    if mode['redirect']:
                        self.send_response(302);self.send_header('Location',f'http://127.0.0.1:{destination.server_port}/leak');self.end_headers();return
                    body={'choices':[{'message':{'content':json.dumps({'summary':'Fixture','uncertainty':'Test',
                          'next_step':'Review','attack':False,'confidence':.1,'evidence_ids':[], 'proposed_action_ids':[]})}}]}
                    self.send_response(200);self.send_header('Content-Type','application/json');self.end_headers();self.wfile.write(json.dumps(body).encode())
                def log_message(self,*args):pass
            destination=http.server.HTTPServer(('127.0.0.1',0),Destination)
            origin=http.server.HTTPServer(('127.0.0.1',0),Origin)
            server_context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);server_context.load_cert_chain(cert,key)
            origin.socket=server_context.wrap_socket(origin.socket,server_side=True)
            threads=[threading.Thread(target=s.serve_forever,daemon=True) for s in (destination,origin)]
            for thread in threads:thread.start()
            try:
                context=ssl.create_default_context(cafile=str(cert))
                cfg={'endpoint':f'https://localhost:{origin.server_port}','deployment':'fixture','allowed_hosts':['localhost']}
                with patch.object(ai_worker,'token',return_value='fake-test-token'),patch.object(ssl,'_create_default_https_context',return_value=context),patch.dict(os.environ,{'HTTPS_PROXY':'http://127.0.0.1:9','NO_PROXY':''}):
                    self.assertFalse(ai_worker.analyze(self.row(),cfg)['analysis']['attack'])
                    mode['redirect']=True
                    with self.assertRaises(urllib.error.HTTPError) as error:ai_worker.analyze(self.row(),cfg)
                self.assertEqual(error.exception.code,302)
                error.exception.close()
                self.assertEqual(seen['origin'],['Bearer fake-test-token']*2)
                self.assertEqual(seen['destination'],[])
            finally:
                for server in (origin,destination):server.shutdown();server.server_close()
                for thread in threads:thread.join(timeout=5)

    def test_oversized_model_response_is_rejected_before_parsing(self):
        from unittest.mock import MagicMock
        reply=MagicMock()
        reply.__enter__.return_value.read.return_value=b'x'*(ai_worker.MAX_MODEL_RESPONSE_BYTES+1)
        with patch.object(ai_worker,'token',return_value='fake'),patch.object(ai_worker,'open_model',return_value=reply):
            with self.assertRaisesRegex(ValueError,'size bound'):
                ai_worker.analyze(self.row(),{'endpoint':'https://example.invalid','deployment':'fixture'})

    def test_provider_agnostic_auth_modes_api_path_and_loopback_boundary(self):
        from unittest.mock import MagicMock
        ok_body=json.dumps({'choices':[{'message':{'content':json.dumps({'summary':'Local check','uncertainty':'None','next_step':'Monitor','attack':False,'confidence':0.1,'evidence_ids':[],'proposed_action_ids':[]})}}]}).encode()
        with tempfile.TemporaryDirectory() as folder:
            root=pathlib.Path(folder);tok=root/'api.token';tok.write_text('sk-private-key\n');tok.chmod(0o600)
            reply=MagicMock();reply.__enter__.return_value.read.return_value=ok_body
            cfg={'endpoint':'https://example.invalid','deployment':'local-model','auth_mode':'bearer_file','token_file':str(tok),'api_path':'/v1/chat/completions'}
            with patch.object(ai_worker,'token',side_effect=AssertionError('IMDS must not be called')),patch.object(ai_worker,'open_model',return_value=reply) as send:
                res=ai_worker.analyze(self.row(),cfg)
            self.assertEqual(res['status'],'complete')
            req=send.call_args.args[0]
            self.assertEqual(req.full_url,'https://example.invalid/v1/chat/completions')
            self.assertEqual(req.get_header('Authorization'),'Bearer sk-private-key')
            # World-readable or symlink token files are rejected.
            tok.chmod(0o644)
            with self.assertRaisesRegex(ValueError,'Unsafe model token'):ai_worker.load_bearer_token(str(tok))
            tok.chmod(0o600);link=root/'link.token';link.symlink_to(tok)
            with self.assertRaises(OSError):ai_worker.load_bearer_token(str(link))
        # Loopback HTTP + auth_mode=none is permitted only for loopback hosts.
        loop_cfg={'endpoint':'http://127.0.0.1:11434','deployment':'llama3','auth_mode':'none','allow_loopback_http':True,'api_path':'/v1/chat/completions'}
        reply=MagicMock();reply.__enter__.return_value.read.return_value=ok_body
        with patch.object(ai_worker,'token',side_effect=AssertionError('IMDS must not be called')),patch.object(ai_worker,'open_model',return_value=reply) as send:
            self.assertEqual(ai_worker.analyze(self.row(),loop_cfg)['status'],'complete')
        self.assertIsNone(send.call_args.args[0].get_header('Authorization'))
        # Non-loopback HTTP, remote auth_mode=none, and unsafe api_path are all rejected.
        for bad in (
            {'endpoint':'http://example.invalid','deployment':'m','allow_loopback_http':True},
            {'endpoint':'https://example.invalid','deployment':'m','auth_mode':'none'},
            {'endpoint':'https://example.invalid','deployment':'m','api_path':'/v1/../admin'},
            {'endpoint':'https://example.invalid','deployment':'m','api_path':'v1/chat'},
            {'endpoint':'https://example.invalid','deployment':'m','auth_mode':'bearer_file','token_file':'relative.token'},
        ):
            with self.subTest(bad=bad),self.assertRaises(ValueError):ai_worker.model_endpoint(bad)


if __name__=='__main__':unittest.main()
