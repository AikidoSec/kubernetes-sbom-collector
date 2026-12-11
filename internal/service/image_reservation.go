package service

import (
	"context"
	"errors"
	"time"

	"aikidoSec.kubernetes-sbom-collector/internal/clients/agent"
	"aikidoSec.kubernetes-sbom-collector/pkg/models"
)

const (
	reservationRenewInterval  = 5 * time.Minute
	reservationRetryInterval  = 30 * time.Second
	reservationRequestTimeout = 10 * time.Second
	// Stop work before the agent's 15-minute TTL if renewals cannot be confirmed.
	reservationRenewalLimit = 14 * time.Minute
)

// KeepImageReservation returns a context for the scan and a stop function to call when it finishes.
func (s *Service) KeepImageReservation(ctx context.Context, status models.ImageStatus) (context.Context, func()) {
	// Older agents don't return a token and keep their existing fixed reservation.
	if status.ReservationToken == "" {
		return ctx, func() {}
	}
	return keepImageReservation(ctx, func(ctx context.Context) error {
		err := s.agentClient.RenewImageReservation(ctx, status)
		if err != nil && !errors.Is(err, agent.ErrImageReservationLost) && !errors.Is(err, context.Canceled) {
			s.logger.LogWarning(err, "error renewing image reservation, will retry", "image", status.Image, "digest", status.Digest, "architecture", status.Architecture)
		}
		return err
	})
}

func keepImageReservation(ctx context.Context, renew func(context.Context) error) (context.Context, func()) {
	ctx, cancel := context.WithCancelCause(ctx)
	lastRenewal := time.Now()
	done := make(chan struct{})
	go func() {
		defer close(done)
		timer := time.NewTimer(reservationRenewInterval)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
			}

			attempt := time.Now()
			deadline := lastRenewal.Add(reservationRenewalLimit)
			remaining := deadline.Sub(attempt)
			if remaining <= 0 {
				cancel(agent.ErrImageReservationLost)
				return
			}
			requestCtx, stop := context.WithTimeout(ctx, min(remaining, reservationRequestTimeout))
			err := renew(requestCtx)
			stop()
			switch {
			case err == nil:
				lastRenewal = attempt
				timer.Reset(reservationRenewInterval)
			case errors.Is(err, agent.ErrImageReservationLost):
				cancel(err)
				return
			default:
				timer.Reset(min(reservationRetryInterval, time.Until(deadline)))
			}
		}
	}()
	return ctx, func() {
		cancel(nil)
		<-done
	}
}
