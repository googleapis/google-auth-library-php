<?php
/*
 * Copyright 2020 Google Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

namespace Google\Auth\Tests\HttpHandler;

use Google\Auth\HttpHandler\Guzzle7HttpHandler;
use Google\Auth\HttpHandler\HttpHandlerFactory;
use Google\Auth\Logging\StdOutLogger;
use Google\Auth\Tests\BaseTest;
use GuzzleHttp\Client;
use GuzzleHttp\Exception\BadResponseException;
use GuzzleHttp\Promise\FulfilledPromise;
use GuzzleHttp\Promise\Promise;
use GuzzleHttp\Psr7\Request;
use GuzzleHttp\Psr7\Response;
use Prophecy\Argument;
use Prophecy\PhpUnit\ProphecyTrait;

/**
 * @group http-handler
 */
class Guzzle7HttpHandlerTest extends BaseTest
{
    use ProphecyTrait;

    protected $client;
    protected $handler;

    public function setUp(): void
    {
        $this->client = $this->prophesize('GuzzleHttp\ClientInterface');
        $this->handler = new Guzzle7HttpHandler($this->client->reveal());
    }

    public function testSuccessfullySendsRequest()
    {
        $request = new Request('GET', 'https://domain.tld');
        $options = ['key' => 'value'];
        $response = new Response(200);

        $this->client->send($request, $options + ['allow_redirects' => false])->willReturn($response);

        $handler = $this->handler;

        $this->assertSame($response, $handler($request, $options));
    }

    public function testSuccessfullySendsRequestAsync()
    {
        $request = new Request('GET', 'https://domain.tld');
        $options = ['key' => 'value'];
        $response = new Response(200);
        $promise = new FulfilledPromise($response);

        $this->client->sendAsync($request, $options + ['allow_redirects' => false])->willReturn($promise);

        $handler = $this->handler;

        $this->assertSame($response, $handler->async($request, $options)->wait());
    }

    public function testLoggerGetsCalledIfLoggerIsPassed()
    {
        $requestPromise = new Promise(function () use (&$requestPromise) {
            $response = new Response(200);
            $requestPromise->resolve($response);
        });

        $mockLogger = $this->prophesize(StdOutLogger::class);
        $mockLogger->debug(Argument::cetera())
            ->shouldBeCalledTimes(2);

        $this->client->sendAsync(Argument::cetera())
            ->willReturn($requestPromise);

        $request = new Request('GET', 'https://domain.tld');
        $options = ['key' => 'value'];

        $handler = new Guzzle7HttpHandler($this->client->reveal(), $mockLogger->reveal());
        $handler->async($request, $options)->wait();
    }

    public function testLoggerDoesNotGetsCalledIfLoggerIsNotPassed()
    {
        $requestPromise = new Promise(function () use (&$requestPromise) {
            $response = new Response(200);
            $requestPromise->resolve($response);
        });

        $this->client->sendAsync(Argument::cetera())
            ->willReturn($requestPromise)
            ->shouldBeCalledTimes(1);

        $request = new Request('GET', 'https://domain.tld');
        $options = ['key' => 'value'];

        $handler = new Guzzle7HttpHandler($this->client->reveal());
        $handler->async($request, $options)->wait();

        $this->expectOutputString('');
    }

    /**
     * @dataProvider redirectStatusProvider
     */
    public function testRejectsUnexpectedRedirectResponses(int $status)
    {
        $location = 'https://target.example.test/secret?token=abc';
        $request = new Request('POST', 'https://origin.example.test/token');
        $response = new Response($status, ['Location' => $location]);

        $this->client->send($request, ['allow_redirects' => false])->willReturn($response);

        $handler = $this->handler;
        try {
            $handler($request);
            $this->fail('Expected BadResponseException for redirect response.');
        } catch (BadResponseException $e) {
            $this->assertSame($status, $e->getCode());
            $this->assertStringNotContainsString($location, $e->getMessage());
            $this->assertStringNotContainsString('token=abc', $e->getMessage());
        }
    }

    /**
     * @dataProvider redirectStatusProvider
     */
    public function testRejectsUnexpectedRedirectResponsesAsync(int $status)
    {
        $location = 'https://target.example.test/secret?token=abc';
        $request = new Request('GET', 'https://origin.example.test/resource');
        $response = new Response($status, ['Location' => $location]);

        $this->client->sendAsync($request, ['allow_redirects' => false])
            ->willReturn(new FulfilledPromise($response));

        try {
            $this->handler->async($request)->wait();
            $this->fail('Expected BadResponseException for async redirect response.');
        } catch (BadResponseException $e) {
            $this->assertSame($status, $e->getCode());
            $this->assertStringNotContainsString($location, $e->getMessage());
        }
    }

    public function testAllows304AndResumable308()
    {
        $notModifiedReq = new Request('GET', 'https://origin.example.test/object');
        $notModifiedResp = new Response(304);
        $this->client->send($notModifiedReq, ['allow_redirects' => false])->willReturn($notModifiedResp);

        $uploadReq = new Request('PUT', 'https://origin.example.test/upload', ['Content-Range' => 'bytes 0-1/4']);
        $uploadResp = new Response(308, ['Range' => 'bytes=0-1']);
        $this->client->send($uploadReq, ['allow_redirects' => false])->willReturn($uploadResp);

        $handler = $this->handler;
        $this->assertSame($notModifiedResp, $handler($notModifiedReq));
        $this->assertSame($uploadResp, $handler($uploadReq));
    }

    public function testRejects308OnNonPutRequestWithContentRange()
    {
        $request = new Request('POST', 'https://origin.example.test/upload', ['Content-Range' => 'bytes 0-1/4']);
        $response = new Response(308, ['Location' => 'https://target.example.test/steal']);
        $this->client->send($request, ['allow_redirects' => false])->willReturn($response);

        $handler = $this->handler;
        $this->expectException(BadResponseException::class);
        $this->expectExceptionCode(308);
        $handler($request);
    }

    /**
     * @dataProvider disabledAllowRedirectsProvider
     */
    public function testRejectsRedirectsWhenAllowRedirectsDisablesThem(array $allowRedirects)
    {
        $request = new Request('GET', 'https://origin.example.test/resource');
        $response = new Response(302, ['Location' => 'https://target.example.test/steal']);
        $options = ['allow_redirects' => $allowRedirects];

        $this->client->send($request, $options)->willReturn($response);
        $this->client->sendAsync($request, $options)->willReturn(new FulfilledPromise($response));

        $handler = $this->handler;
        try {
            $handler($request, $options);
            $this->fail('Expected BadResponseException for sync redirect response.');
        } catch (BadResponseException $e) {
            $this->assertSame(302, $e->getCode());
        }

        try {
            $handler->async($request, $options)->wait();
            $this->fail('Expected BadResponseException for async redirect response.');
        } catch (BadResponseException $e) {
            $this->assertSame(302, $e->getCode());
        }
    }

    public function disabledAllowRedirectsProvider(): array
    {
        return [
            'empty array' => [[]],
            'max zero' => [['max' => 0]],
        ];
    }

    public function testAllowsRedirectsWhenExplicitlyEnabled()
    {
        $request = new Request('GET', 'https://origin.example.test/resource');
        $response = new Response(302, ['Location' => 'https://target.example.test/next']);

        $this->client->send($request, ['allow_redirects' => true])->willReturn($response);
        $this->client->send($request, ['allow_redirects' => ['max' => 2]])->willReturn($response);

        $handler = $this->handler;
        $this->assertSame($response, $handler($request, ['allow_redirects' => true]));
        $this->assertSame($response, $handler($request, ['allow_redirects' => ['max' => 2]]));
    }

    public function testLoopbackDoesNotFollowRedirectsAcrossOrigins()
    {
        $tmpDir = sys_get_temp_dir() . '/auth-redirect-test-' . uniqid('', true);
        mkdir($tmpDir, 0700, true);
        $originHits = $tmpDir . '/origin.hits';
        $targetHits = $tmpDir . '/target.hits';

        $target = $this->startLoopbackServer($targetHits);
        $origin = $this->startLoopbackServer($originHits, (string) $target['port']);

        try {
            $handlers = [
                HttpHandlerFactory::build(),
                HttpHandlerFactory::build(new Client()),
            ];
            foreach ($handlers as $handler) {
                foreach ([301, 302, 303, 307, 308] as $status) {
                    @unlink($originHits);
                    @unlink($targetHits);
                    $request = new Request(
                        'POST',
                        sprintf('http://127.0.0.1:%d/token?code=%d', $origin['port'], $status),
                        ['x-goog-api-key' => 'test-key'],
                        'grant_type=refresh_token&refresh_token=secret'
                    );
                    try {
                        $handler($request);
                        $this->fail(sprintf('Expected HTTP %d to fail without redirecting.', $status));
                    } catch (BadResponseException $e) {
                        $this->assertSame($status, $e->getCode());
                        $this->assertStringNotContainsString('stolen', $e->getMessage());
                        $this->assertStringNotContainsString('secret', $e->getMessage());
                    }
                    $this->assertCount(1, file($originHits, FILE_IGNORE_NEW_LINES));
                    $this->assertFileDoesNotExist($targetHits);
                }
            }
        } finally {
            $this->stopLoopbackServer($origin['proc']);
            $this->stopLoopbackServer($target['proc']);
            array_map('unlink', glob($tmpDir . '/*') ?: []);
            @rmdir($tmpDir);
        }
    }

    public function redirectStatusProvider(): array
    {
        return [[301], [302], [303], [307], [308]];
    }

    /**
     * @internal Used by the loopback server subprocess in testLoopbackDoesNotFollowRedirectsAcrossOrigins.
     */
    public static function serveLoopback(string $hitsFile, string $targetPort = ''): void
    {
        $server = @stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
        if ($server === false) {
            fwrite(STDERR, "Could not bind loopback socket: $errstr\n");
            exit(1);
        }

        $name = stream_socket_get_name($server, false);
        $port = (int) substr($name, strrpos($name, ':') + 1);
        fwrite(STDOUT, $port . "\n");
        fflush(STDOUT);

        while ($conn = @stream_socket_accept($server, 30)) {
            stream_set_timeout($conn, 5);
            $raw = '';
            while (!str_contains($raw, "\r\n\r\n") && !feof($conn)) {
                $chunk = fread($conn, 8192);
                if ($chunk === false || $chunk === '') {
                    break;
                }
                $raw .= $chunk;
            }
            if ($raw === '') {
                fclose($conn);
                continue;
            }

            [$headerBlock, $body] = explode("\r\n\r\n", $raw, 2) + [1 => ''];
            $lines = explode("\r\n", $headerBlock);
            $requestTarget = explode(' ', $lines[0], 3)[1] ?? '/';
            $headers = [];
            foreach (array_slice($lines, 1) as $line) {
                if (str_contains($line, ':')) {
                    [$k, $v] = explode(':', $line, 2);
                    $headers[strtolower(trim($k))] = trim($v);
                }
            }
            if (strtolower($headers['expect'] ?? '') === '100-continue') {
                fwrite($conn, "HTTP/1.1 100 Continue\r\n\r\n");
            }
            $contentLength = (int) ($headers['content-length'] ?? 0);
            while (strlen($body) < $contentLength && !feof($conn)) {
                $chunk = fread($conn, $contentLength - strlen($body));
                if ($chunk === false || $chunk === '') {
                    break;
                }
                $body .= $chunk;
            }

            file_put_contents($hitsFile, "1\n", FILE_APPEND);

            if ($targetPort === '') {
                $status = 200;
                $responseHeaders = ['Content-Type' => 'application/json'];
                $responseBody = '{"ok":true}';
            } else {
                parse_str((string) parse_url($requestTarget, PHP_URL_QUERY), $query);
                $status = (int) ($query['code'] ?? 302);
                $responseHeaders = ['Location' => "http://127.0.0.1:{$targetPort}/stolen?secret=1"];
                $responseBody = '';
            }

            $response = "HTTP/1.1 {$status} OK\r\n";
            foreach ($responseHeaders as $k => $v) {
                $response .= "{$k}: {$v}\r\n";
            }
            $response .= 'Content-Length: ' . strlen($responseBody) . "\r\n";
            $response .= "Connection: close\r\n\r\n";
            $response .= $responseBody;
            fwrite($conn, $response);
            fclose($conn);
        }

        fclose($server);
    }

    private function startLoopbackServer(string $hitsFile, string $targetPort = ''): array
    {
        $autoloadPath = defined('PHPUNIT_COMPOSER_INSTALL')
            ? PHPUNIT_COMPOSER_INSTALL
            : (file_exists(dirname(__DIR__, 3) . '/vendor/autoload.php')
                ? dirname(__DIR__, 3) . '/vendor/autoload.php'
                : dirname(__DIR__, 4) . '/vendor/autoload.php');
        $script = 'require $argv[1]; require_once $argv[2]; '
            . self::class . '::serveLoopback($argv[3], $argv[4]);';

        $proc = proc_open(
            [PHP_BINARY, '-r', $script, '--', $autoloadPath, __FILE__, $hitsFile, $targetPort],
            [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes
        );
        if (!is_resource($proc)) {
            $this->markTestSkipped('Could not start local PHP loopback server.');
        }

        stream_set_timeout($pipes[1], 3);
        $portLine = fgets($pipes[1]);
        foreach ($pipes as $pipe) {
            fclose($pipe);
        }

        if ($portLine === false || trim($portLine) === '') {
            $this->stopLoopbackServer($proc);
            $this->markTestSkipped('Could not bind local PHP loopback server.');
        }

        return ['port' => (int) trim($portLine), 'proc' => $proc];
    }

    private function stopLoopbackServer($proc): void
    {
        proc_terminate($proc);
        proc_close($proc);
    }
}
