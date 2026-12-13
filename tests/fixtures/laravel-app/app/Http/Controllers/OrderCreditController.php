<?php

namespace App\Http\Controllers;

use App\Models\Order;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class OrderCreditController extends Controller
{
    public function issue(Request $request, Order $order)
    {
        $this->authorize('refund', $order);
        $amount = (int) $request->input('amount_cents');
        return DB::transaction(function () use ($order, $amount) {
            $locked = Order::query()->lockForUpdate()->findOrFail($order->id);
            $paid = $locked->refunds()->where('status', 'paid')->sum('amount_cents');
            $remaining = $locked->total_cents - $paid;
            if ($amount <= 0 || $amount > $remaining) {
                abort(422);
            }
            $locked->refunds()->create(['amount_cents' => $amount, 'status' => 'paid']);
            return response()->noContent(201);
        });
    }
}
