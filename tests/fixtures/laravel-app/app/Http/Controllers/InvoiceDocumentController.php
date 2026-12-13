<?php

namespace App\Http\Controllers;

use App\Models\Account;
use Illuminate\Support\Facades\Storage;

class InvoiceDocumentController extends Controller
{
    public function download(Account $account, int $documentId)
    {
        $document = $account->documents()->findOrFail($documentId);
        $this->authorize('view', $document);
        return Storage::disk('private')->download($document->storage_path);
    }
}
