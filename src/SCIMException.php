<?php

namespace InStacks\UserAccess;

use Exception;

// A SCIM request that has to be refused: the HTTP status plus a message that
// is safe to show the client. SCIM::throwError() raises it and runRouter()
// turns it into the SCIM error body, so a handler never ends the script itself.
class SCIMException extends Exception
{
    private int $status;

    public function __construct(int $status, string $description)
    {
        parent::__construct($description);
        $this->status = $status;
    }

    public function getStatus(): int
    {
        return $this->status;
    }

}
