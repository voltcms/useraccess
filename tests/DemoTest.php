<?php

use PHPUnit\Framework\TestCase;

// The demo UI has no test runner of its own; this keeps the two things that
// decide whether user input ends up as markup.
class DemoTest extends TestCase
{
    private static function script(): string
    {
        return (string) file_get_contents('demo/ui/js/useraccess.js');
    }

    // Without the option, simple-datatables parses every cell as HTML.
    public function testEveryTableShowsItsCellsAsText(): void
    {
        $tables = substr_count(self::script(), 'new simpleDatatables.DataTable(');

        $this->assertSame(3, $tables);
        $this->assertSame($tables, preg_match_all('/new simpleDatatables\.DataTable\([^{]*\{\s*\.\.\.UserAccess\.TABLE_OPTIONS,/', self::script()));
        $this->assertStringContainsString('static TABLE_OPTIONS = { type: "string" };', self::script());
    }

    public function testNothingIsInsertedAsMarkup(): void
    {
        $this->assertDoesNotMatchRegularExpression('/innerHTML|outerHTML|insertAdjacentHTML|document\.write/', self::script());
    }

}
