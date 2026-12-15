<?php
/*
 * Copyright 2024 Google Inc.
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

namespace Google\Auth\Tests\Cache;

use DateTime;
use Google\Auth\Cache\FileSystemCacheItemPool;
use Google\Auth\Cache\TypedItem;
use PHPUnit\Framework\TestCase;
use Psr\Cache\InvalidArgumentException;
use Symfony\Component\Filesystem\Filesystem;

class FileSystemCacheItemPoolTest extends TestCase
{
    private string $cachePath;
    private Filesystem $filesystem;
    private FileSystemCacheItemPool $pool;
    private array $invalidChars = [
        '`', '~', '!', '@', '#', '$',
        '%', '^', '&', '*', '(', ')',
        '-', '=', '+', '[', ']', '{',
        '}', '\\', ';', '\'', '"', '<',
        '>', ',', '/', ' ',
    ];

    public function setUp(): void
    {
        $this->cachePath = sys_get_temp_dir() . '/google_auth_php_test/';
        $this->filesystem = new Filesystem();
        $this->filesystem->remove($this->cachePath);
        $this->pool = new FileSystemCacheItemPool($this->cachePath);
    }

    public function tearDown(): void
    {
        $this->filesystem->remove($this->cachePath);
    }

    public function testInstanceCreatesCacheFolder()
    {
        $this->assertTrue(file_exists($this->cachePath));
        $this->assertTrue(is_dir($this->cachePath));
    }

    public function testSaveAndGetItem()
    {
        $item = $this->getNewItem();
        $item->expiresAfter(60);
        $this->pool->save($item);
        $retrievedItem = $this->pool->getItem($item->getKey());

        $this->assertTrue($retrievedItem->isHit());
        $this->assertEquals($retrievedItem->get(), $item->get());
    }

    public function testSaveAndGetExpiredItem()
    {
        $item = $this->getNewItem();
        $item->expiresAt(new DateTime('yesterday'));
        $this->pool->save($item);
        $retrievedItem = $this->pool->getItem($item->getKey());

        $this->assertFalse($retrievedItem->isHit());
        $this->assertNull($retrievedItem->get());
    }

    public function testGetItemLegacyCacheFile()
    {
        $key = 'LegacyItem';
        $itemPath = $this->cachePath . '/' . $key;
        file_put_contents($itemPath, serialize('legacyValue'));

        $retrievedItem = $this->pool->getItem($key);

        $this->assertTrue($retrievedItem->isHit());
        $this->assertEquals('legacyValue', $retrievedItem->get());
    }

    public function testGetItemEmptyFileReturnsMiss()
    {
        $key = 'EmptyItem';
        file_put_contents($this->cachePath . '/' . $key, '');

        $retrievedItem = $this->pool->getItem($key);

        $this->assertFalse($retrievedItem->isHit());
        $this->assertNull($retrievedItem->get());
    }

    public function testHasItem()
    {
        $item = $this->getNewItem();
        $this->assertFalse($this->pool->hasItem($item->getKey()));
        $this->pool->save($item);
        $this->assertTrue($this->pool->hasItem($item->getKey()));
    }

    public function testDeleteItem()
    {
        $item = $this->getNewItem();
        $this->pool->save($item);

        $this->assertTrue($this->pool->deleteItem($item->getKey()));
        $this->assertFalse($this->pool->hasItem($item->getKey()));
    }

    public function testDeleteItems()
    {
        $items = [
            $this->getNewItem(),
            $this->getNewItem('NewItem2'),
            $this->getNewItem('NewItem3')
        ];

        foreach ($items as $item) {
            $this->pool->save($item);
        }

        $itemKeys = array_map(fn ($item) => $item->getKey(), $items);

        $result = $this->pool->deleteItems($itemKeys);
        $this->assertTrue($result);
    }

    public function testGetItems()
    {
        $items = [
            $this->getNewItem(),
            $this->getNewItem('NewItem2'),
            $this->getNewItem('NewItem3')
        ];

        foreach ($items as $item) {
            $this->pool->save($item);
        }

        $keys = array_map(fn ($item) => $item->getKey(), $items);
        array_push($keys, 'NonExistant');

        $retrievedItems = $this->pool->getItems($keys);

        foreach ($items as $item) {
            $this->assertTrue($retrievedItems[$item->getKey()]->isHit());
        }

        $this->assertFalse($retrievedItems['NonExistant']->isHit());
    }

    public function testClear()
    {
        $item = $this->getNewItem();
        $this->pool->save($item);
        $this->assertLessThan(scandir($this->cachePath), 2);
        $this->pool->clear();
        // Clear removes all the files, but scandir returns `.` and `..` as files
        $this->assertEquals(count(scandir($this->cachePath)), 2);
    }

    public function testSaveDeferredAndCommit()
    {
        $item = $this->getNewItem();
        $this->pool->saveDeferred($item);
        $this->assertFalse($this->pool->getItem($item->getKey())->isHit());

        $this->pool->commit();
        $this->assertTrue($this->pool->getItem($item->getKey())->isHit());
    }

    /**
    * @dataProvider provideInvalidChars
    */
    public function testGetItemWithIncorrectKeyShouldThrowAnException($char)
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage(
            "The key '$char' is not valid. The key should follow the pattern |^[a-zA-Z0-9_\.! ]+$|"
        );
        $item = $this->getNewItem($char);
        $this->pool->getItem($item->getKey());
    }

    /**
    * @dataProvider provideInvalidChars
    */
    public function testGetItemsWithIncorrectKeyShouldThrowAnException($char)
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage(
            "The key '$char' is not valid. The key should follow the pattern |^[a-zA-Z0-9_\.! ]+$|"
        );
        $item = $this->getNewItem($char);
        $this->pool->getItems([$item->getKey()]);
    }

    /**
    * @dataProvider provideInvalidChars
    */
    public function testHasItemWithIncorrectKeyShouldThrowAnException($char)
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage(
            "The key '$char' is not valid. The key should follow the pattern |^[a-zA-Z0-9_\.! ]+$|"
        );
        $item = $this->getNewItem($char);
        $this->pool->hasItem($item->getKey());
    }

    /**
     * @dataProvider provideInvalidChars
     */
    public function testDeleteItemWithIncorrectKeyShouldThrowAnException($char)
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage(
            "The key '$char' is not valid. The key should follow the pattern |^[a-zA-Z0-9_\.! ]+$|"
        );
        $item = $this->getNewItem($char);
        $this->pool->deleteItem($item->getKey());
    }

    /**
    * @dataProvider provideInvalidChars
    */
    public function testDeleteItemsWithIncorrectKeyShouldThrowAnException($char)
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage(
            "The key '$char' is not valid. The key should follow the pattern |^[a-zA-Z0-9_\.! ]+$|"
        );
        $item = $this->getNewItem($char);
        $this->pool->deleteItems([$item->getKey()]);
    }

    public function testSaveDoesNotTruncateBeforeAcquiringLock()
    {
        $key = 'LockedSaveKey';
        $initial = new TypedItem($key);
        $initial->set('initial');
        $this->assertTrue($this->pool->save($initial));

        $itemPath = $this->cachePath . '/' . $key;
        $handle = fopen($itemPath, 'rb');
        $this->assertIsResource($handle);
        $this->assertTrue(flock($handle, LOCK_SH));

        $proc = null;
        $pipes = [];
        try {
            [$proc, $pipes] = $this->spawnCacheHelper('saveCacheItem', [$this->cachePath, $key, 'updated']);
            $this->assertSame('READY', trim((string) fgets($pipes[1])));
            usleep(100000);

            rewind($handle);
            $contents = stream_get_contents($handle);
            $this->assertNotSame('', $contents, 'Cache file was truncated before exclusive lock was acquired.');
            $cached = unserialize($contents);
            $this->assertInstanceOf(TypedItem::class, $cached);
            $this->assertSame('initial', $cached->get());
        } finally {
            flock($handle, LOCK_UN);
            fclose($handle);
            $exitCode = $proc !== null ? $this->finishCacheHelper($proc, $pipes)[0] : null;
        }

        $this->assertSame(0, $exitCode);
        $updated = $this->pool->getItem($key);
        $this->assertTrue($updated->isHit());
        $this->assertSame('updated', $updated->get());
    }

    public function testGetItemWaitsForExclusiveLock()
    {
        $key = 'LockedReadKey';
        $initial = new TypedItem($key);
        $initial->set('initial');
        $this->assertTrue($this->pool->save($initial));

        $itemPath = $this->cachePath . '/' . $key;
        $handle = fopen($itemPath, 'cb');
        $this->assertIsResource($handle);
        $this->assertTrue(flock($handle, LOCK_EX));

        $proc = null;
        $pipes = [];
        $locked = true;
        try {
            $this->assertTrue(ftruncate($handle, 0));
            $this->assertTrue(rewind($handle));
            fwrite($handle, 'O:26:"Google\\Auth\\Cache\\TypedItem":');
            fflush($handle);

            [$proc, $pipes] = $this->spawnCacheHelper('readCacheItem', [$this->cachePath, $key]);
            $this->assertSame('READY', trim((string) fgets($pipes[1])));
            usleep(100000);

            $status = proc_get_status($proc);
            $this->assertTrue($status['running'], 'getItem() did not wait for exclusive write lock.');

            $final = new TypedItem($key);
            $final->set('final');
            $this->assertTrue(ftruncate($handle, 0));
            $this->assertTrue(rewind($handle));
            fwrite($handle, serialize($final));
            fflush($handle);
            flock($handle, LOCK_UN);
            $locked = false;

            [$exitCode, $stdout, $stderr] = $this->finishCacheHelper($proc, $pipes);
            $proc = null;
        } finally {
            if ($locked) {
                flock($handle, LOCK_UN);
            }
            fclose($handle);
            if ($proc !== null) {
                $this->finishCacheHelper($proc, $pipes);
            }
        }

        $this->assertSame(0, $exitCode, $stderr);
        $result = json_decode(trim($stdout), true);
        $this->assertSame(['isHit' => true, 'value' => 'final'], $result);
    }

    /**
     * @internal Used by subprocess in testSaveDoesNotTruncateBeforeAcquiringLock.
     */
    public static function saveCacheItem(string $cachePath, string $key, string $value): void
    {
        $pool = new FileSystemCacheItemPool($cachePath);
        $item = new TypedItem($key);
        $item->set($value);
        fwrite(STDOUT, "READY\n");
        fflush(STDOUT);
        if (!$pool->save($item)) {
            exit(1);
        }
    }

    /**
     * @internal Used by subprocess in testGetItemWaitsForExclusiveLock.
     */
    public static function readCacheItem(string $cachePath, string $key): void
    {
        $pool = new FileSystemCacheItemPool($cachePath);
        fwrite(STDOUT, "READY\n");
        fflush(STDOUT);
        $item = $pool->getItem($key);
        fwrite(STDOUT, json_encode(['isHit' => $item->isHit(), 'value' => $item->get()]) . "\n");
        fflush(STDOUT);
    }

    /**
     * @param string $method
     * @param list<string> $args
     * @return array{0: resource, 1: array<int, resource>}
     */
    private function spawnCacheHelper(string $method, array $args): array
    {
        $autoloadPath = defined('PHPUNIT_COMPOSER_INSTALL')
            ? PHPUNIT_COMPOSER_INSTALL
            : (file_exists(dirname(__DIR__, 3) . '/vendor/autoload.php')
                ? dirname(__DIR__, 3) . '/vendor/autoload.php'
                : dirname(__DIR__, 4) . '/vendor/autoload.php');
        $script = sprintf(
            'require $argv[1]; require_once $argv[2]; %s::%s(...array_slice($argv, 3));',
            self::class,
            $method
        );

        $proc = proc_open(
            array_merge([PHP_BINARY, '-r', $script, '--', $autoloadPath, __FILE__], $args),
            [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes
        );
        $this->assertIsResource($proc, 'Could not start PHP helper subprocess.');
        fclose($pipes[0]);
        unset($pipes[0]);
        stream_set_timeout($pipes[1], 5);

        return [$proc, $pipes];
    }

    /**
     * @param resource $proc
     * @param array<int, resource> $pipes
     * @return array{0: int, 1: string, 2: string}
     */
    private function finishCacheHelper($proc, array $pipes): array
    {
        $stdout = isset($pipes[1]) ? (string) stream_get_contents($pipes[1]) : '';
        $stderr = isset($pipes[2]) ? (string) stream_get_contents($pipes[2]) : '';
        foreach ($pipes as $pipe) {
            fclose($pipe);
        }
        $exitCode = proc_close($proc);

        return [$exitCode, $stdout, $stderr];
    }

    private function getNewItem(null|string $key = null): TypedItem
    {
        $item = new TypedItem($key ?? 'NewItem');
        $item->set('NewValue');

        return $item;
    }

    public function provideInvalidChars(): array
    {
        return array_map(fn ($char) => [$char], $this->invalidChars);
    }
}
