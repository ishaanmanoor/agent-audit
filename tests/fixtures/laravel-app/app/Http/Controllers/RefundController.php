<?php

namespace App\Http\Controllers;

use App\Models\Order;
use Illuminate\Http\Request;

class RefundController extends Controller
{
    public function store(Request $request, Order $order)
    {
        $this->authorize('refund', $order);
        $amount = (int) $request->input('amount_cents');
        if ($amount <= 0 || $amount > $order->total_cents) {
            abort(422);
        }

        $order->refunds()->create(['amount_cents' => $amount, 'status' => 'paid']);
        return response()->noContent(201);
    }
}
