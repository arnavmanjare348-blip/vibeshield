import { NextRequest, NextResponse } from 'next/server'
import Stripe from 'stripe'

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!, { apiVersion: '2023-10-16' })

// VULNERABLE: No signature verification!
export async function POST(request: NextRequest) {
  const body = await request.text()
  const sig = request.headers.get('stripe-signature')

  // Missing: stripe.webhooks.constructEvent(body, sig, webhookSecret)
  // This allows forged webhook events
  const event = JSON.parse(body)

  console.log('Received Stripe event:', event.type)
  return NextResponse.json({ received: true })
}