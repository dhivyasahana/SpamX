import json
from unittest.mock import patch
from agent.providers import AdaptionProvider, parse_proposal


def test_adaption_request_and_response(monkeypatch):
    monkeypatch.setenv('ADAPTION_API_KEY', 'test-placeholder')
    monkeypatch.setenv('ADAPTION_MODEL', 'account-model-id')
    observed = {}
    class Response:
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def read(self, limit):
            return json.dumps({'choices':[{'message':{'content':'{"response":"Ready"}'}}]}).encode()
    class Opener:
        def open(self, request, timeout):
            observed['url'] = request.full_url
            observed['body'] = json.loads(request.data)
            observed['auth'] = request.get_header('Authorization')
            assert timeout == 30
            return Response()
    with patch('urllib.request.build_opener', return_value=Opener()):
        result = AdaptionProvider().propose([{'role':'user','content':'hello'}])
    assert parse_proposal(result) == {'response':'Ready'}
    assert observed['url'] == 'https://api.prod.adaptionlabs.ai/api/v1/chat/completions'
    assert observed['body']['model'] == 'account-model-id'
    assert observed['auth'] == 'Bearer test-placeholder'
    assert 'tools' not in observed['body']


def test_gemini_sdk_config_without_tools():
    import pytest
    pytest.importorskip('google.genai')
    from google.genai import types
    config = types.GenerateContentConfig(response_mime_type='application/json', temperature=0)
    assert not config.tools

def test_gemini_adapter_request_without_execution(monkeypatch):
    import pytest
    pytest.importorskip('google.genai')
    from types import SimpleNamespace
    from agent.providers import GeminiProvider
    monkeypatch.setenv('GEMINI_API_KEY', 'test-placeholder')
    monkeypatch.setenv('GEMINI_MODEL', 'account-model-id')
    provider = GeminiProvider()
    with patch.object(provider.client.models, 'generate_content', return_value=SimpleNamespace(text='{"response":"Ready"}')) as generate:
        assert parse_proposal(provider.propose([{'role':'system','content':'system'}, {'role':'user','content':'hello'}])) == {'response':'Ready'}
    request = generate.call_args.kwargs
    assert request['model'] == 'account-model-id'
    assert not request['config'].tools
    assert request['contents'][0].parts[0].text == 'hello'
    provider.client.close()
